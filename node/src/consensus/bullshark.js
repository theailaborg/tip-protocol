/**
 * @file @tip-protocol/node/src/consensus/bullshark.js
 * @description Bullshark ordering protocol for TIP consensus.
 *
 * Takes the certificate DAG produced by Narwhal and outputs a deterministic
 * total order of all transactions. Every node running the same algorithm on
 * the same certificate DAG produces the exact same transaction order.
 *
 * How it works:
 *   - Rounds are grouped into waves of 2 (odd = propose, even = vote)
 *   - Each wave has a leader (round-robin by sorted node IDs)
 *   - The leader's certificate in the odd round is the "anchor candidate"
 *   - If 2/3+ of even-round certificates reference the anchor → it's COMMITTED
 *   - Committed anchor → walk DAG backwards → collect all unreached txs → output in order
 *
 * The ordering is deterministic because:
 *   1. Leader selection: sorted node IDs, round-robin
 *   2. Commit rule: 2/3+ threshold (same on all nodes)
 *   3. DAG walk: BFS with deterministic ordering (by round, then author_node_id)
 *   4. Tx ordering within certificate: preserved from batch (mempool drain order)
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const { computeQuorum, parentsBoundAt } = require("./certificate");
const { buildRotationTx } = require("./rotation-coordinator");
const { computeStateMerkleRoot, computeTxsMerkleRoot } = require("./state-root");
const { CONSENSUS } = require("../../../shared/protocol-constants");
const { shake256, canonicalJson, mldsaSign, mldsaVerify, verifyTxId } = require("../../../shared/crypto");
const { nowMs } = require("../../../shared/time");
const { computeNextRotationCommittee, epochIndexOfTime } = require("./participants");
const { getLogger } = require("../logger");
const { TX_REJECTION_REASON, TX_TYPES, DECIDER_ERROR_LOG_INTERVAL_MS } = require("../../../shared/constants");
const { createRejectionSink } = require("./tx-rejection-sink");
const { createShadowDecider, waveOfRound } = require("./shadow-decide");
const { activeAtRound, activationWave, canDecideWave, bindingWave, bindingRound, recordsRound } = require("./deterministic-commit");

const log = getLogger("tip.bullshark");

/**
 * Create the Bullshark ordering layer.
 *
 * @param {Object} options
 * @param {Object}   options.dag            DAG store (read certificates)
 * @param {Function} options.getNodeIds     () => sorted array of registered node IDs
 * @param {Function} options.onOrderedTxs   (txs, round) => called with deterministically ordered txs
 * @param {Object}   [options.proposer]     Optional rotation proposer config. When
 *                                          present, bullshark fires committee rotations
 *                                          per §4 + #34 (event-driven + 7d backstop).
 *                                          Required fields:
 *                                            - nodeId: own TIP node_id
 *                                            - nodePrivateKey: ML-DSA-65 sk for signing
 *                                            - nodePublicKey: ML-DSA-65 pk (to include in
 *                                              new_committee — own pubkey for the rotation)
 *                                            - submitTx: (tx) => Promise — pushes the
 *                                              built rotation tx into the mempool/consensus
 *                                              so it goes through the normal Bullshark path
 *                                          Optional:
 *                                            - getNodePublicKey(nodeId) => string|null —
 *                                              looks up other committee members' pubkeys
 *                                              for the new_committee field. Defaults to
 *                                              dag.getNode(nodeId)?.public_key.
 * @returns {Object} Bullshark instance
 */
function createBullshark({ dag, getNodeIds, onOrderedTxs, proposer, onMissingCertsTimeout, onCertsPruned, certRetentionFloor = null }) {
  // Track which certificates have already been ordered (by hash)
  const _orderedCertHashes = new Set();

  // Track last committed round to avoid re-processing
  let _lastCommittedRound = 0;

  // Parked anchor commit: when _walkAnchoredCertChain detects missing parent
  // certs, we defer the commit rather than producing a truncated (wrong) causal
  // history. Cleared when the missing certs arrive (via onCertSaved) or when
  // the retry timer expires (fall back to best-effort commit with what we have).
  let _pendingAnchorCommit = null; // { voteRound, anchorCert, missingHashes, timer }
  // A snapshot install prunes rows its cut lacks: a commit applied mid-install loses its
  // effects but keeps its tx row, so replay skips it. Ordering waits for the install.
  let _orderingPaused = false;

  // No-loss sweep before cert GC: rows go to the node-local tx_rejections table
  // (never part of the state root), so nodes may differ here without diverging.
  const _persistRejection = createRejectionSink({ dag, nodeId: proposer && proposer.nodeId });
  let _lastSweptCutoff = 0;

  // Read-only shadow of the next commit rule (shadow-decide.js). Records the
  // anchor it would commit per wave and compares with what this rule commits;
  // it never orders, writes or sends. TIP_SHADOW_DECIDE=0 turns it off.
  const _shadowOn = process.env.TIP_SHADOW_DECIDE !== "0";
  let _shadow = null;
  function _deciderErrorLog(level, label) {
    let lastAt = 0;
    let skipped = 0;
    return function logDeciderError(err, voteRound) {
      const t = nowMs();
      if (t - lastAt < DECIDER_ERROR_LOG_INTERVAL_MS) { skipped++; return; }
      log[level](`${label}: decision up to round ${voteRound} failed${skipped ? ` (${skipped} more since the last report)` : ""}: ${err && err.message}`);
      lastAt = t;
      skipped = 0;
    };
  }
  const _newShadow = () => (_shadowOn ? createShadowDecider({
    getCertificate: (h) => dag.getCertificate(h),
    getCertificateByAuthorRound: (a, r) => dag.getCertificateByAuthorRound(a, r),
    getCertificatesByRound: (r) => dag.getCertificatesByRound(r),
    committeeAt: (r) => getNodeIds(r),
    onError: _deciderErrorLog("warn", "Shadow rule"),
  }) : null);
  _shadow = _newShadow();
  const _liveByWave = new Map();          // wave -> anchor hash this rule committed
  let _shadowReconciledWave = -1;
  let _liveLastWave = -1;
  const _shadowCmp = { agree: 0, anchor_mismatch: 0, shadow_only: 0, live_only: 0 };

  function _noteLiveAnchor(proposeRound, anchorHash) {
    if (!_shadow) return;
    const w = waveOfRound(proposeRound);
    _liveByWave.set(w, anchorHash);
    if (w > _liveLastWave) _liveLastWave = w;
    while (_liveByWave.size > 4096) _liveByWave.delete(_liveByWave.keys().next().value);
  }

  // Compare every wave both rules have settled: the shadow has committed past
  // it and this rule has committed past it.
  // A snapshot install replaces the history the shadow read: start it afresh.
  function _resetShadow() {
    if (!_shadowOn) return;
    _shadow = _newShadow();
    _liveByWave.clear();
    _shadowReconciledWave = -1;
    _liveLastWave = -1;
  }

  function _shadowStep(voteRound) {
    if (!_shadow || _orderingPaused) return;
    try {
      _shadow.advance(voteRound);
      const st = _shadow.stats();
      const upto = Math.min(st.shadow_last_committed_wave, _liveLastWave);
      const from = Math.max(_shadowReconciledWave + 1, st.shadow_floor_wave == null ? Infinity : st.shadow_floor_wave);
      for (let w = from; w <= upto; w++) {
        const sd = _shadow.decisionAt(w);
        if (sd === undefined) continue;
        const live = _liveByWave.get(w) || null;
        if (sd.anchor === live) _shadowCmp.agree++;
        else if (sd.anchor && live) { _shadowCmp.anchor_mismatch++; log.warn(`Shadow rule: wave ${w} anchor differs (shadow ${sd.anchor.slice(0, 12)}, live ${live.slice(0, 12)})`); }
        else if (sd.anchor) _shadowCmp.shadow_only++;
        else _shadowCmp.live_only++;
      }
      if (upto > _shadowReconciledWave) _shadowReconciledWave = upto;
    } catch (err) {
      log.debug(`Shadow rule step failed at round ${voteRound}: ${err.message}`);
    }
  }

  // ── Deterministic commit (Phase 1, from wave W*) ─────────────────────────
  // From the activation wave the anchors to commit come from the decider
  // (shadow-decide.js with live options), a pure function of the stored
  // certificates. Decided anchors queue in order and are applied one by one
  // through _checkAnchorCommit({ det }); a missing certificate parks the
  // queue. The cursor (last applied wave and its anchor) is persisted in
  // consensus_meta so a restart resumes from it.
  const _detQueue = [];                      // [{ wave, round, anchor, leader, direct, voidRotations? }]
  const _detApplied = [];                    // recent applied anchors, for audit and tests
  const _voidedCounted = new Set();          // rotation tx ids already counted in det_rotations_voided
  const DET_APPLIED_KEPT = 4096;
  let _detPrevIndex = 0;
  let _detDecider = null;
  let _detLastAppliedWave = -1;
  // The decision waits for a certificate this node never got: { hash, round, since }, the lowest one.
  // The catch-up asks from the round after the last committed one, so one missing at that round or
  // below was never asked for, and the commit stood still while the rounds went on.
  let _detWait = null;
  let _detMissing = null;                    // the same, of the step under way
  function _noteDetMissing(hash, round) {
    if (!_detMissing || round < _detMissing.round || (round === _detMissing.round && hash < _detMissing.hash)) _detMissing = { hash, round };
  }
  function _detMeta(key) {
    try { return dag.getConsensusMeta ? dag.getConsensusMeta(key) : null; } catch { return null; }
  }
  // The last applied anchor, as one value: { wave, anchor, ts, old }. The three separate keys are kept for a
  // release that reads only those. `old` is the wave they held before, until they are written too: with any
  // other wave than these two such a release ran in between, on or back to a snapshot below, and its keys count.
  const DET_CURSOR_META_KEY = "det_cursor";
  let _detCursorOwed = null;                        // a cursor the store refused
  function _detCursor() {
    if (_detCursorOwed) return _detCursorOwed;
    const old = { wave: _detMeta("det_last_applied_wave"), anchor: _detMeta("det_last_applied_anchor"), ts: _detMeta("det_last_anchor_ts") };
    let one = null;
    try { one = JSON.parse(_detMeta(DET_CURSOR_META_KEY) || "null"); } catch { one = null; }
    return one && (one.wave === "" || Number.isSafeInteger(one.wave)) && (old.wave === String(one.wave) || old.wave === one.old) ? one : old;
  }
  function _newDetDecider() {
    const W = activationWave();
    if (!Number.isFinite(W)) return null;
    const raw = _detCursor().wave;
    const saved = raw == null || raw === "" ? NaN : Number(raw);
    _detLastAppliedWave = Number.isSafeInteger(saved) && saved >= W ? saved : W - 1;
    return createShadowDecider({
      getCertificate: (h) => dag.getCertificate(h),
      getCertificateByAuthorRound: (a, r) => dag.getCertificateByAuthorRound(a, r),
      getCertificatesByRound: (r) => dag.getCertificatesByRound(r),
      committeeAt: (r) => getNodeIds(r),
      floorWave: W,
      lastCommittedWave: _detLastAppliedWave,
      requireParentQuorum: true,
      // From the binding wave (the activation wave unless a later binding
      // round is set): before it, on the propose round's committee, as a
      // network that ran the rule before that round counted them.
      votesAtVoteRound: (w) => w >= bindingWave(),
      maxWalkWaves: Infinity,
      // Never past a wave whose committee could still change (deterministic-commit.js),
      // unless nothing inside that window can commit and the chain past it
      // commits no committee change (else the rule would wait forever).
      canDecide: (w) => canDecideWave(w, _lastCommittedRound),
      extendWindow: (anchorHash, w) => _chainIsRotationFree(anchorHash, w),
      onError: _deciderErrorLog("error", "Deterministic commit"),
      onMissing: _noteDetMissing,
    });
  }

  /**
   * True when committing this anchor's chain cannot change a committee the
   * decision for wave `w` reads (rounds up to 2w + 2): every certificate it
   * would order (its stored history not yet ordered) is present, and no
   * COMMITTEE_ROTATION record in them could take effect by then. A rotation
   * whose effective round is past 2w + 2 cannot matter, and one taking effect
   * fewer than LEAD rounds after the earliest round the chain can commit it
   * is refused by the lead rule (business-rules). Anything else: false (wait),
   * or { voidRotations } once no anchor that orders it can commit directly
   * before it takes effect.
   */
  // Settled answers only ("unknown" is asked again once the previous rotation is stored). Lazy: the
  // validators load after consensus in some entry points.
  const _rotationSigCache = new Map();              // by id: only asked for records whose id is that of their content
  const _isUnderItsId = (tx) => { try { return verifyTxId(tx); } catch { return false; } };
  function _rotationSignatureState(tx) {
    const hit = tx.tx_id ? _rotationSigCache.get(tx.tx_id) : undefined;
    if (hit) return hit;
    const state = require("../validators/business-rules").rotationSignatureState(dag, tx.data, { shake256, canonicalJson, mldsaVerify });
    if (tx.tx_id && state !== "unknown") {
      if (_rotationSigCache.size >= 256) _rotationSigCache.delete(_rotationSigCache.keys().next().value);
      _rotationSigCache.set(tx.tx_id, state);
    }
    return state;
  }

  function _chainIsRotationFree(anchorHash, w) {
    const start = dag.getCertificate(anchorHash);
    if (!start) return false;
    const readsUpTo = Number.isFinite(w) ? 2 * w + 2 : Infinity;
    const earliestCommit = _lastCommittedRound + 1;
    let latestRotation = null;
    try {
      const lr = dag.getLatestRotation ? dag.getLatestRotation() : null;
      if (lr && Number.isInteger(lr.rotation_number)) latestRotation = lr.rotation_number;
    } catch { latestRotation = null; }
    const seen = new Set();
    const walked = [];
    const holding = [];
    const stack = [start];
    while (stack.length > 0) {
      const c = stack.pop();
      if (seen.has(c.hash) || _orderedCertHashes.has(c.hash)) continue;
      seen.add(c.hash);
      walked.push(c);
      for (const tx of (c.batch && c.batch.txs) || []) {
        if (!tx || tx.tx_type !== TX_TYPES.COMMITTEE_ROTATION) continue;
        if (!_isUnderItsId(tx)) continue;   // never committed, on any node
        const eff = Number(tx.data && tx.data.effective_round);
        if (!Number.isFinite(eff)) return false;
        if (eff > readsUpTo) continue;
        if (eff < earliestCommit + CONSENSUS.ROTATION_ACTIVATION_LEAD_ROUNDS) continue;
        // Only the next rotation can commit through this chain (a later one needs it first, and this
        // walk meets it), and only if a quorum of the previous committee signed it: any other record
        // is refused at commit on every node, so it cannot hold the decision.
        if (latestRotation != null && Number(tx.data && tx.data.rotation_number) !== latestRotation + 1) continue;
        if (_rotationSignatureState(tx) === "unsigned") continue;
        holding.push({ tx, eff });
      }
      for (const h of c.parent_hashes || []) {
        if (seen.has(h) || _orderedCertHashes.has(h)) continue;
        const p = dag.getCertificate(h);
        if (!p) { _noteDetMissing(h, c.round - 1); return false; }
        stack.push(p);
      }
    }
    if (holding.length === 0) return true;
    // When no anchor that orders the record can commit directly before it takes effect, no node decides it
    // in time: every node decides this chain on the committee in force and refuses it (else the rule would
    // wait for ever). Only anchors in this history whose own history holds the record can order it.
    if (!_detDecider) return false;
    walked.sort((a, b) => a.round - b.round);
    const voided = new Set();
    for (const { tx, eff } of holding) {
      if (!tx.tx_id) return false;
      if (voided.has(tx.tx_id)) continue;
      const holders = new Set();
      for (const c of walked) {
        const here = ((c.batch && c.batch.txs) || []).some(t => t && t.tx_id === tx.tx_id && _isUnderItsId(t));
        if (here || (c.parent_hashes || []).some(h => holders.has(h))) holders.add(c.hash);
      }
      if (!_detDecider.noDirectCommitBefore(eff, (h) => holders.has(h))) return false;
      voided.add(tx.tx_id);
    }
    return { voidRotations: [...voided] };
  }

  function _detStep(voteRound) {
    if (_orderingPaused) { _metrics.anchor_checks_paused++; return; }
    // An old-rule anchor parked for a missing certificate commits on its own first, as on a node
    // that had the certificate; deciding past it would fold its records into the rule's first anchor.
    if (_pendingAnchorCommit && !_pendingAnchorCommit.det) return;
    if (!_detDecider) _detDecider = _newDetDecider();
    if (!_detDecider) return;
    _detMissing = null;
    try {
      const decided = _detDecider.advance(voteRound);
      // Every catch-up steps through the vote rounds again, and the first of them need not reach the missing
      // certificate: the wait keeps its age until something is decided or that certificate is here.
      if (decided.length > 0) _detWait = null;
      else if (_detWait && !dag.getCertificate(_detWait.hash)) {
        if (_detMissing && _detMissing.round < _detWait.round) _detWait = { ..._detMissing, since: _detWait.since };
      } else _detWait = _detMissing && { ..._detMissing, since: performance.now() };
      for (const a of decided) _detQueue.push(a);
    } catch (err) {
      log.error(`Deterministic commit: decision at round ${voteRound} failed: ${err.message}`);
      return;
    }
    _detDrain();
  }

  function _detDrain() {
    while (_detQueue.length > 0) {
      if (_orderingPaused) return;
      if (_pendingAnchorCommit) return;   // parked (either rule): wait
      const a = _detQueue[0];
      const anchorCert = dag.getCertificate(a.anchor);
      if (!anchorCert) { log.warn(`Deterministic commit: decided anchor ${a.anchor.slice(0, 12)} not stored, waiting`); return; }
      // One transaction: the anchor's records, presence, commit row and the cursor. A crash between
      // them would leave the anchor applied with the old cursor, and a restart would apply it twice.
      const before = {
        index: _consensusIndex, ts: _lastAnchorTimestamp, round: _lastCommittedRound, pruned: _lastPrunedRotation,
        swept: _lastSweptCutoff, anchors: _metrics.anchors_committed, txs: _metrics.txs_committed, owed: _detCursorOwed,
      };
      let r;
      try {
        r = _inTransaction(() => {
          const res = _checkAnchorCommit(a.round + 1, { det: { anchorCert, leader: a.leader, wave: a.wave, direct: a.direct, voidRotations: a.voidRotations } });
          if (res === "applied") _saveDetCursor(a.wave, a.anchor);
          return res;
        });
      } catch (err) {
        // Its certificates stay ordered, so the next attempt applies it without its records at the index and
        // time it would have had: the same on every node when the error is (a retry would stall them all on it).
        // A node-local error leaves this node's root apart, and the root check resyncs it.
        _consensusIndex = before.index;
        _lastAnchorTimestamp = before.ts;
        _lastCommittedRound = before.round;
        _lastPrunedRotation = before.pruned;
        _lastSweptCutoff = before.swept;
        _metrics.anchors_committed = before.anchors;
        _metrics.txs_committed = before.txs;
        _detCursorOwed = before.owed;
        _metrics.det_apply_failures++;
        log.error(`Deterministic commit: applying wave ${a.wave} failed, it is applied without its records: ${err.message}`);
        return;
      }
      if (r !== "applied") return;
      _detQueue.shift();
      _detLastAppliedWave = a.wave;
      _detApplied.push({ wave: a.wave, anchor: a.anchor, index: _consensusIndex, time: _lastAnchorTimestamp, direct: !!a.direct });
      if (_detApplied.length > DET_APPLIED_KEPT) _detApplied.shift();
      _metrics.det_anchors_applied++;
      if (!a.direct) _metrics.anchors_committed_linked++;
    }
  }

  function _inTransaction(fn) {
    return typeof dag.runInTransaction === "function" ? dag.runInTransaction(fn) : fn();
  }

  /** True once it is stored (the separate keys may still be owed: _detCursor() reads past them). */
  function _saveDetCursor(wave, anchor, ts = _lastAnchorTimestamp) {
    if (!dag.setConsensusMeta) return true;
    _detCursorOwed = { wave, anchor, ts };
    try {
      // First, so the separate keys are never ahead of it.
      dag.setConsensusMeta(DET_CURSOR_META_KEY, JSON.stringify({ ..._detCursorOwed, old: _detMeta("det_last_applied_wave") }));
      _detCursorOwed = null;
      dag.setConsensusMeta("det_last_applied_wave", wave);
      dag.setConsensusMeta("det_last_applied_anchor", anchor);
      dag.setConsensusMeta("det_last_anchor_ts", ts);
      dag.setConsensusMeta(DET_CURSOR_META_KEY, JSON.stringify({ wave, anchor, ts }));   // all agree: `old` is over
    } catch (err) { log.warn(`Deterministic commit: cursor write failed: ${err.message}`); }
    return !_detCursorOwed;
  }

  function _resetDet() {
    _detQueue.length = 0;
    _detDecider = null;
    _detWait = null;
  }

  // Bullshark counters — cumulative over process lifetime.
  const _metrics = {
    anchors_committed: 0,
    det_anchors_applied: 0,     // anchors applied under the deterministic rule
    anchors_committed_linked: 0, // of those, anchors reached by a later direct commit
    det_index_floor_lifts: 0,   // a wave index at or below the old counter (must stay 0)
    det_apply_failures: 0,      // anchor transactions that threw (the anchor is then applied without its records)
    det_rotations_voided: 0,    // committee changes refused: no wave before their effective round could commit
    anchors_no_support: 0,
    txs_committed: 0,
    certs_pruned: 0,
    gc_runs: 0,
    gc_failures: 0,
    // txs found in certificates about to be pruned that were never committed
    // or rejected; each is recorded as sealed_never_committed before the prune.
    gc_unordered_txs_recorded: 0,
    // §4 + #34: rotation proposer fired (regardless of whether the
    // tx eventually commits). Increments each time _maybeProposeCommitteeRotation
    // builds + submits a COMMITTEE_ROTATION tx. Pairs with the dag-level
    // committee_history row count to compute success rate.
    committee_rotation_proposals: 0,
    anchors_deferred_incomplete_dag: 0,  // anchor walks that parked due to missing parent certs
    anchor_checks_paused: 0,             // anchor checks skipped while a snapshot install runs
    anchors_unblocked_by_cert: 0,        // parked anchors that resumed after missing cert arrived
    bft_time_violations: 0,              // anchors skipped for BFT-time monotonicity violations
  };

  // Monotonic commit sequence number (§15). One per successful anchor
  // commit, regardless of round. Restored from persisted commits on boot so
  // the index survives restarts. Exposed downstream via saveCommit so
  // indexers / audit tools can resume from "give me everything after N".
  // #44: prefer the persisted consensus_meta value (anchor count, exact
  // even on idle restarts). Fall back to max(commits.consensus_index)
  // for legacy DBs that pre-date consensus_meta — that floor is at least
  // as high as the last tx-bearing commit's index, so we don't go
  // backwards. May temporarily under-report on idle until the next
  // anchor commit re-anchors via setConsensusMeta.
  let _consensusIndex = 0;
  try {
    const meta = dag.getConsensusMeta ? dag.getConsensusMeta("last_consensus_index") : null;
    if (meta != null) {
      _consensusIndex = Number(meta) || 0;
    } else if (dag.getLatestConsensusIndex) {
      _consensusIndex = dag.getLatestConsensusIndex() || 0;
    }
  } catch { _consensusIndex = 0; }

  // BFT Time — last successfully-committed anchor cert timestamp. Used to
  // enforce strict monotonicity across anchors: every new anchor's
  // `cert.timestamp` must be greater than this value or it is rejected
  // (deterministic across nodes since they all see the same cert).
  // Initialised from the latest persisted commit row so the bound survives
  // restart. On a fresh chain (no prior commit), the floor is
  // BFT_TIME_GENESIS_MS — every node parses the genesis ISO string into
  // the same integer ms anchor.
  let _lastAnchorTimestamp = 0;
  let _lastPrunedRotation = 0;
  try {
    const latestCommit = dag.getLatestCommit ? dag.getLatestCommit() : null;
    if (latestCommit && latestCommit.cert_timestamp) {
      _lastAnchorTimestamp = Number(latestCommit.cert_timestamp) || 0;
    }
  } catch { _lastAnchorTimestamp = 0; }

  // Initialize from persisted state
  function _initFromDAG() {
    try {
      const latestRound = dag.getLatestRound();
      if (latestRound === 0) return;

      // Mark all existing certificates as ordered so they won't be re-collected.
      // On restart, Narwhal resumes from latestRound+1 — Bullshark only processes new rounds.
      _lastCommittedRound = latestRound;
      // Start at the prune horizon, not round 1: rounds below it hold no certs,
      // so scanning from 1 is O(latestRound) and grows for the life of the chain.
      const earliestCertRound = dag.getEarliestCertRound ? dag.getEarliestCertRound() : 0;
      for (let r = Math.max(1, earliestCertRound); r <= latestRound; r++) {
        try {
          const certs = dag.getCertificatesByRound(r);
          for (const cert of certs) _orderedCertHashes.add(cert.hash);
        } catch (err) {
          log.warn(`Failed to load certificates for round ${r}: ${err.message}`);
        }
      }

      log.info(`Bullshark initialized: last committed round ${latestRound}, ${_orderedCertHashes.size} certificates`);
      _initDeterministicCursor();
    } catch (err) {
      log.error(`Bullshark initialization failed: ${err.message}`);
    }
  }

  /**
   * Restart once an activation round is set (#385). Treating every stored
   * certificate as ordered drops the certificates sealed after the last
   * applied anchor: other nodes commit them in their next anchors, this node
   * never would. The ordered set is rebuilt from the last applied anchor:
   *   - under the deterministic rule, exactly its history (every earlier
   *     applied anchor lies in it), and the committed round is its vote round;
   *   - before the rule applied an anchor, the history of the last anchor
   *     the old rule applied, and the committed round its vote round (also
   *     marking every stored certificate at or below it, as a restart did
   *     before, left those certificates' records unapplied on that node);
   *   - with no anchor at all yet, nothing is ordered.
   * With no activation set (the release default) this does nothing.
   */
  function _initDeterministicCursor() {
    const W = activationWave();
    if (!Number.isFinite(W)) return;
    const meta = (k) => (dag.getConsensusMeta ? dag.getConsensusMeta(k) : null);
    const raiseFloor = (ts) => { if (Number.isSafeInteger(ts) && ts > _lastAnchorTimestamp) _lastAnchorTimestamp = ts; };
    let anchorHash = null, resumeRound = NaN, underRule = false, wave = NaN;
    try {
      const cursor = _detCursor();
      wave = Number(cursor.wave);
      anchorHash = cursor.anchor;
      if (Number.isSafeInteger(wave) && wave >= W && anchorHash) {
        resumeRound = 2 * wave + 2;
        underRule = true;
      } else {
        // An anchor without records writes no commit row; its time is kept here.
        raiseFloor(Number(meta("det_prev_anchor_ts")));
        anchorHash = meta("det_prev_anchor");
        resumeRound = Number(meta("det_prev_anchor_round"));
        if (anchorHash === null && _consensusIndex === 0 && !(dag.getLatestCommit && dag.getLatestCommit())) {
          // This chain has had no anchor yet: every stored certificate is still to be ordered.
          _orderedCertHashes.clear();
          _lastCommittedRound = 0;
          return;
        }
        if (!anchorHash || !Number.isSafeInteger(resumeRound)) return;
        // A later commit row is a later anchor: the node stopped before it noted that one, or
        // another release applied it.
        const last = dag.getLatestCommit ? dag.getLatestCommit() : null;
        if (last && last.anchor_cert_hash && Number(last.round) > resumeRound) {
          anchorHash = last.anchor_cert_hash;
          resumeRound = Number(last.round);
        }
      }
    } catch { return; }
    const anchor = dag.getCertificate(anchorHash);
    if (!anchor) { log.warn(`Deterministic commit: last applied anchor ${String(anchorHash).slice(0, 12)} not stored; keeping the full ordered set`); return; }
    _rebuildOrdered(anchor);
    _lastCommittedRound = resumeRound;
    if (underRule) {
      const saved = _detCursor().ts;
      let ts = saved == null || saved === "" ? NaN : Number(saved);
      // A store written before det_last_anchor_ts existed (the rule run
      // without it): the last applied anchor's own time, never below the
      // last commit row's (an anchor lifted past its own time is not known).
      if (!Number.isSafeInteger(ts) && Number.isInteger(anchor.timestamp)) ts = anchor.timestamp;
      raiseFloor(ts);
    } else {
      // The old rule never lifts an anchor, so its own time is the one it was applied with.
      raiseFloor(anchor.timestamp);
    }
    log.info(`Deterministic commit: resumed after round ${_lastCommittedRound} (${underRule ? "rule" : "before the rule"}), ${_orderedCertHashes.size} certificates ordered`);
  }

  /**
   * The ordered set becomes `anchor`'s stored history, inserted oldest first
   * as commits insert them, so the ordered-set cap drops the oldest entries.
   */
  function _rebuildOrdered(anchor) {
    const marked = new Map();
    const stack = [anchor];
    while (stack.length > 0) {
      const c = stack.pop();
      if (marked.has(c.hash)) continue;
      marked.set(c.hash, c);
      for (const h of c.parent_hashes || []) {
        if (marked.has(h)) continue;
        const p = dag.getCertificate(h);
        if (p) stack.push(p);
      }
    }
    _orderedCertHashes.clear();
    for (const c of [...marked.values()].sort((a, b) => a.round - b.round || String(a.author_node_id).localeCompare(String(b.author_node_id)))) {
      _orderedCertHashes.add(c.hash);
    }
  }

  _initFromDAG();
  let _orderingBaseRound = _lastCommittedRound;   // see orderingBaseRound()

  /**
   * Called by Narwhal when a round completes (2/3+ certificates collected).
   * Checks if this round triggers an anchor commit. If so, orders all
   * uncommitted txs reachable from the anchor.
   *
   * @param {Array} certificates   Certificates from the completed round
   * @param {number} round         The completed round number
   */
  function onRoundComplete(certificates, round) {
    if (!certificates || !Array.isArray(certificates) || round <= 0) {
      log.warn(`onRoundComplete: invalid args (round=${round}, certs=${certificates?.length})`);
      return;
    }

    if (_detCursorOwed) _saveDetCursor(_detCursorOwed.wave, _detCursorOwed.anchor, _detCursorOwed.ts);
    if (round <= _lastCommittedRound) return;

    // Only check for anchor on even rounds (vote rounds)
    if (round % 2 !== 0) return;

    try {
      _checkAnchorCommit(round);
    } catch (err) {
      log.error(`Anchor check failed at round ${round}: ${err.message}`);
    }
    _shadowStep(round);
  }

  // Catch up the committed frontier from certs already in the DAG: cert-sync
  // imports certs without driving commit (gossip does, via onCertSaved), so a
  // synced-but-behind node would otherwise hold the certs and never commit them.
  function driveCommit(uptoRound) {
    const target = Number(uptoRound) || 0;
    let advanced = 0;
    for (let vr = _lastCommittedRound + 1; vr <= target; vr++) {
      if (vr % 2 !== 0 || vr <= _lastCommittedRound) continue;   // anchors check on even rounds
      const before = _lastCommittedRound;
      try { _checkAnchorCommit(vr); }
      catch (err) { log.warn(`driveCommit: anchor check failed at round ${vr}: ${err.message}`); }
      if (_lastCommittedRound > before) advanced++;
      _shadowStep(vr);
    }
    if (advanced > 0) log.debug(`Bullshark: driveCommit committed ${advanced} anchor(s) up to round ${_lastCommittedRound}`);
    return _lastCommittedRound;
  }

  /**
   * Check if the leader's certificate from the propose round is committed.
   */
  // det: { anchorCert, leader, wave, direct } when the deterministic rule has
  // already decided this anchor; then this function only applies it.
  // Returns "applied" when the anchor was applied, "parked" when it waits for
  // missing certificates, undefined otherwise.
  function _checkAnchorCommit(voteRound, { force = false, det = null } = {}) {
    if (_orderingPaused) { _metrics.anchor_checks_paused++; return; }
    const proposeRound = voteRound - 1;
    if (!det && waveOfRound(proposeRound) >= activationWave()) {
      _detStep(voteRound);
      return;
    }
    // Once the deterministic rule has applied an anchor, the old rule never
    // commits again (a late or parked anchor of an earlier wave is folded into
    // the rule's history instead). Before the activation this never holds.
    if (!det && _lastCommittedRound >= 2 * activationWave() + 2) return;
    const leader = det ? det.leader : _getLeader(proposeRound);
    if (!leader) {
      log.warn(`Round ${voteRound}: no leader for propose round ${proposeRound}`);
      return;
    }

    // Get leader's certificate
    let leaderCert;
    try {
      leaderCert = det ? det.anchorCert : dag.getCertificateByAuthorRound(leader, proposeRound);
    } catch (err) {
      log.error(`Failed to read leader cert ${leader} round ${proposeRound}: ${err.message}`);
      return;
    }
    if (!leaderCert) {
      log.debug(`Round ${voteRound}: leader ${leader} has no cert in round ${proposeRound}`);
      return;
    }

    // Check commit rule: 2/3+ of vote round certs reference the leader's cert
    let voteCerts;
    try {
      voteCerts = dag.getCertificatesByRound(voteRound);
    } catch (err) {
      log.error(`Failed to read vote certs for round ${voteRound}: ${err.message}`);
      return;
    }

    // Committee is wave-stable — use voteRound's wave (same as proposeRound's)
    // so quorum matches what the vote-round cert authors were computing when
    // they signed. Deterministic across nodes regardless of current round.
    const nodeIds = getNodeIds(voteRound);
    if (!nodeIds || nodeIds.length === 0) {
      log.warn(`Round ${voteRound}: no registered nodes`);
      return;
    }
    const quorum = computeQuorum(nodeIds.length);

    let supportCount = 0;
    for (const voteCert of voteCerts) {
      if (_referencesAncestor(voteCert, leaderCert.hash, proposeRound)) {
        supportCount++;
      }
    }

    if (!det && supportCount < quorum) {
      _metrics.anchors_no_support++;
      log.debug(`Round ${voteRound}: anchor ${leader} not committed (${supportCount}/${quorum} support)`);
      return;
    }

    // BFT-Time monotonicity gate — enforced HERE (after support check, before
    // any state mutation) so a bad-timestamp anchor is rejected without
    // touching `_consensusIndex`, `_metrics`, or commit row state. The
    // anchor's `cert.timestamp` was already verified at cert level
    // (median of acks.signed_at, signature-bound). Cross-anchor monotonicity
    // is the one invariant cert verification can't see — needs the global
    // commit history. The `commits` table is never GC'd, so prev anchor's
    // timestamp is always available.
    //
    // On floor failure (round 1, no prior anchor): use BFT_TIME_GENESIS_MS.
    // This blocks pre-launch anchors and guards against `cert.timestamp = 0`
    // regressions. After the first anchor lands, _lastAnchorTimestamp moves
    // forward and the genesis floor never matters again.
    //
    // On rejection: log loudly, return early. The anchor is not committed,
    // _lastCommittedRound does not advance — Bullshark will pick this up
    // again next vote round and either still reject (operator must
    // investigate / halt-gate trips) or accept if the next anchor's
    // timestamp is healthier. This is deterministic across nodes — every
    // node sees the same cert with the same timestamp and makes the same
    // decision.
    const floor = _lastAnchorTimestamp || CONSENSUS.BFT_TIME_GENESIS_MS;
    // Under the deterministic rule a decided anchor is never skipped: its
    // time is lifted to just past the previous anchor's, the same on every node.
    const certTs = det
      ? Math.max(Number.isInteger(leaderCert.timestamp) ? leaderCert.timestamp : 0, floor + 1)
      : leaderCert.timestamp;
    if (!det && (!Number.isInteger(certTs) || certTs <= floor)) {
      _metrics.bft_time_violations++;
      log.error(
        `BFT-Time monotonicity violation at round ${voteRound}: ` +
        `anchor cert.timestamp=${certTs} (leader=${leader}), floor=${floor} ` +
        `(${_lastAnchorTimestamp ? "prev anchor" : "genesis"}). Skipping anchor commit.`
      );
      return;
    }

    // ANCHOR COMMITTED
    _metrics.anchors_committed++;
    log.debug(`Round ${voteRound}: anchor COMMITTED — leader ${leader}, support ${supportCount}/${nodeIds.length}`);

    // #44: consensus_index ticks on EVERY successful anchor commit, not
    // just tx-bearing ones. Matches Mysten's sub_dag_index semantics —
    // a monotonic counter of consensus events that's meaningful for
    // liveness ("network advancing?") regardless of activity level.
    // Persisted via consensus_meta so the value survives restart on
    // idle federations (where commit rows are sparse and the column-on-
    // commits recovery path would under-report).
    // Under the deterministic rule the index is the anchor's wave plus one
    // (waves count from 0): unique, increasing and the same on every node,
    // and above every earlier index, because the old counter counts at most
    // one anchor a wave, so it is at most the activation wave.
    _detPrevIndex = _consensusIndex;
    // Before a later binding round the index is the wave, as the commit rows
    // that network already stored past the activation have it.
    const detIndex = det ? det.wave + (det.wave >= bindingWave() ? 1 : 0) : 0;
    if (det && detIndex <= _consensusIndex) {
      // Only a corrupted counter gets here; kept unique and logged.
      _metrics.det_index_floor_lifts++;
      log.error(`Deterministic commit: wave ${det.wave} index ${detIndex} is not above consensus index ${_consensusIndex}`);
    }
    _consensusIndex = det ? Math.max(detIndex, _consensusIndex + 1) : _consensusIndex + 1;
    if (dag.setConsensusMeta) {
      try { dag.setConsensusMeta("last_consensus_index", _consensusIndex); }
      catch (err) { log.warn(`Round ${voteRound}: consensus_meta write failed: ${err.message}`); }
    }

    // #75 — rotation participation tally. Walk the BFT-anchored DAG
    // chain from the leader cert and increment for every author and
    // ack-signer of every cert in the chain. Walking the DAG (not just
    // leaderCert.acknowledgments) closes the small-committee admission
    // gap: with quorum=1, the anchor cert seals on the leader's self-
    // ack alone, so peer acks never make it into leaderCert. Their
    // certs DO appear as parents of the leader's anchor cert — so by
    // walking the parent chain we count them too. Without this walk,
    // late joiners can never accumulate participation under quorum=1
    // and can never be admitted — catch-22.
    //
    // Bit-identical across all nodes: the BFT-anchored DAG is committed
    // by Bullshark, every node walks the same set of certs, so every
    // node's increments are identical. The counter table ends up bit-
    // identical, so the "qualified for next rotation?" check at the
    // boundary returns the same answer everywhere — no §4/#74 divergence.
    //
    // Attribution: credits go to the rotation ACTIVE at cert.round (record
    // lookup), never to a rotation derived from local _consensusIndex. Records
    // commit LEAD rounds before activating and walks are commit-ordered, so
    // every node maps the same cert to the same rotation (bit-identical RP).
    const { certs: anchoredCerts, missingHashes, missingMinRound } = _walkAnchoredCertChain(leaderCert);

    // Option A — DAG completeness gate. If any parent certs are missing, park
    // this anchor commit instead of producing a truncated causal history.
    // A truncated walk produces a different tx set than peers → byzantine_fork.
    // Anti-entropy will pull the missing certs; onCertSaved unblocks us
    // immediately when they arrive. Fallback timer commits best-effort after
    // BULLSHARK_DEFER_MS to prevent liveness stall if certs were GC'd by peers.
    // force=true skips re-parking — used by the timeout fallback to prevent
    // an infinite defer→timeout→defer loop when missing certs are GC'd by peers.
    if (missingHashes.size > 0 && det) {
      // A decided anchor waits for its full history; the queue behind it waits
      // too. Never a truncated commit. The index tick above is undone.
      _consensusIndex = _detPrevIndex;
      if (dag.setConsensusMeta) {
        try { dag.setConsensusMeta("last_consensus_index", _consensusIndex); } catch { /* best effort */ }
      }
      if (_pendingAnchorCommit) clearTimeout(_pendingAnchorCommit.timer);
      _metrics.anchors_deferred_incomplete_dag++;
      const DEFER_MS = CONSENSUS.BULLSHARK_DEFER_MS || 4000;
      const timer = setTimeout(() => {
        if (_pendingAnchorCommit && _pendingAnchorCommit.det && _pendingAnchorCommit.voteRound === voteRound) {
          const stillMissing = _pendingAnchorCommit.missingHashes.size;
          _pendingAnchorCommit = null;
          if (stillMissing > 0 && typeof onMissingCertsTimeout === "function") {
            log.warn(`Round ${voteRound}: decided anchor still misses ${stillMissing} cert(s), triggering snapshot resync`);
            onMissingCertsTimeout(voteRound, stillMissing);
          } else {
            _detDrain();
          }
        }
      }, DEFER_MS);
      // missingMinRound and parkedAt let the restart back-fill find the gap
      // (parkedAnchorGap); without them a decided anchor waited for the
      // timer's snapshot resync instead of a pull from a peer.
      _pendingAnchorCommit = { voteRound, anchorCert: leaderCert, missingHashes, timer, missingMinRound, parkedAt: performance.now(), det: true };
      return "parked";
    }
    if (missingHashes.size > 0 && !_pendingAnchorCommit && !force) {
      _metrics.anchors_deferred_incomplete_dag++;
      const DEFER_MS = CONSENSUS.BULLSHARK_DEFER_MS || 4000;
      log.warn(
        `Round ${voteRound}: anchor DAG incomplete — ${missingHashes.size} parent cert(s) missing. ` +
        `Parking commit for up to ${DEFER_MS}ms for anti-entropy to fill gaps.`
      );
      const timer = setTimeout(() => {
        if (_pendingAnchorCommit && _pendingAnchorCommit.voteRound === voteRound) {
          const stillMissing = _pendingAnchorCommit.missingHashes.size;
          // The missing certs were never produced (node was paused) — AE can't
          // pull what doesn't exist. Force-committing with a truncated cert set
          // produces a different tx set than honest peers → byzantine_fork halt.
          // Trigger a snapshot resync instead so we pull the correct committed
          // state from a peer rather than writing divergent state locally.
          if (stillMissing > 0) {
            // NEVER force-commit a truncated wave: it produces a different tx
            // set than peers (byzantine_fork). Resync when wired; otherwise
            // leave the anchor unparked for gossip/AE to retry with full certs.
            _pendingAnchorCommit = null;
            if (typeof onMissingCertsTimeout === "function") {
              log.warn(
                `Round ${voteRound}: deferred anchor timed out with ${stillMissing} cert(s) permanently ` +
                `missing , triggering snapshot resync instead of force-committing divergent state`
              );
              onMissingCertsTimeout(voteRound, stillMissing);
            } else {
              log.error(`Round ${voteRound}: deferred anchor timed out with ${stillMissing} cert(s) missing and no resync handler , holding commit, retrying on next cert/round`);
            }
          } else {
            log.warn(`Round ${voteRound}: deferred anchor timed out , committing (certs arrived)`);
            _pendingAnchorCommit = null;
            _checkAnchorCommit(voteRound, { force: true });
          }
        }
      }, DEFER_MS);
      _pendingAnchorCommit = { voteRound, anchorCert: leaderCert, missingHashes, timer, missingMinRound, parkedAt: performance.now() };
      return;
    }

    // Timed-out retry or complete walk: clear parking state if this is the retry.
    if (_pendingAnchorCommit && _pendingAnchorCommit.voteRound === voteRound) {
      clearTimeout(_pendingAnchorCommit.timer);
      _pendingAnchorCommit = null;
    }

    _noteLiveAnchor(proposeRound, leaderCert.hash);

    // Mark collected certs as ordered now (complete walk or forced commit).
    for (const cert of anchoredCerts) {
      _orderedCertHashes.add(cert.hash);
    }

    if (dag.incrementRotationParticipation) {
      try {
        // Presence bucket = which time slice of the epoch this anchor commit
        // landed in, from the anchor's BFT timestamp (deterministic everywhere).
        // Each node is credited ONCE per anchor (authors + ack signers deduped)
        // so the tally reads as anchors-participated-in: a pure time-presence
        // measure that equally-online nodes score identically on, regardless
        // of how many certs/acks each contributed.
        const rpBucket = _participationBucket(certTs);
        const seenByRotation = new Map();
        for (const cert of anchoredCerts) {
          const certRotation = _rotationNumberAt(cert.round);
          let seen = seenByRotation.get(certRotation);
          if (!seen) { seen = new Set(); seenByRotation.set(certRotation, seen); }
          if (cert.author_node_id) seen.add(cert.author_node_id);
          // From the binding round acks are proof only: which quorum a certificate carries is
          // its author's choice, so presence counts authors (every node's tally stays the same).
          if (parentsBoundAt(cert.round)) continue;
          for (const ack of (cert.acknowledgments || [])) {
            if (ack && ack.acker_node_id) seen.add(ack.acker_node_id);
          }
        }
        for (const [certRotation, seen] of seenByRotation) {
          for (const node_id of seen) {
            dag.incrementRotationParticipation(node_id, certRotation, rpBucket);
          }
        }
      } catch (err) {
        log.warn(`Round ${voteRound}: rotation_participation increment failed: ${err.message}`);
        // Best-effort. The counter table is operational metadata, not
        // consensus-critical — a missed increment slightly miscounts one
        // anchor's participation but doesn't break correctness. Other
        // nodes' tallies are unaffected.
      }
    }

    // Time-based boundary: rotation due when this anchor's BFT ts lands in a
    // later epoch bucket than the latest rotation's committed_at. The condition
    // re-fires at every anchor until the rotation commits (natural retry), and
    // production never pauses, so the 2026-05-03 halt class cannot form.
    const latestRot = (typeof dag.getLatestRotation === "function") ? dag.getLatestRotation() : null;
    if (latestRot && certTs > 0) {
      const marker = Number(latestRot.committed_at) || CONSENSUS.BFT_TIME_GENESIS_MS;
      if (epochIndexOfTime(certTs) > epochIndexOfTime(marker)) {
        const nextRotation = latestRot.rotation_number + 1;
        const alreadyInCH = (typeof dag.getCommitteeRotation === "function")
          ? !!dag.getCommitteeRotation(nextRotation)
          : false;
        if (!alreadyInCH) {
          _processRotationBoundary(_consensusIndex, voteRound, leader, latestRot.rotation_number);
        }
      }
      // Post-rotation cleanup: prune old rotation_participation rows once per
      // observed rotation advance.
      if (latestRot.rotation_number >= 3 && latestRot.rotation_number > _lastPrunedRotation
        && dag.pruneRotationParticipationBefore) {
        _lastPrunedRotation = latestRot.rotation_number;
        try {
          dag.pruneRotationParticipationBefore(latestRot.rotation_number - 2);
        } catch (err) {
          log.warn(`Rotation cleanup: prune participation failed: ${err.message}`);
        }
      }
    }

    // Extract txs from the certs we just walked. We can't call
    // _collectOrderedTxs again — the walker already marked these certs
    // in _orderedCertHashes during the participation pass, so a second
    // walk would skip them all. Extract directly from anchoredCerts,
    // which the walker already returned in the deterministic
    // (round ASC, author_node_id ASC) order tx commit needs.
    const orderedTxs = [];
    let recordsTime = 0;   // the newest time among the certificates that carry these records
    for (const cert of anchoredCerts) {
      for (const tx of (cert.batch?.txs || [])) {
        if (!tx || !tx.tx_id) continue;
        orderedTxs.push(tx);
        if (det && Number.isSafeInteger(cert.timestamp) && cert.timestamp > recordsTime) recordsTime = cert.timestamp;
      }
    }

    // Commit row writes are still gated on tx-bearing rounds. Empty
    // anchors carry no new state — writing a row per anchor would make
    // the commits table grow wall-clock-driven (~3 GB/year on 2s rounds)
    // instead of activity-driven (~hundreds of MB/year). Each commit row
    // still stamps the current `consensus_index` so commit-row indices
    // are monotonic with GAPS for the empty rounds — the
    // `idx_commits_index` UNIQUE constraint allows gaps.
    //
    // Under future GC (§2 in narwhal-parity-gap.md), empty-round certs
    // can be pruned freely because no commit row references them.
    if (orderedTxs.length > 0) {
      log.info(`Round ${voteRound}: committing ${orderedTxs.length} ordered txs`);
      // Only advance committed round AFTER successful processing.
      // If onOrderedTxs throws, we don't advance — will retry next round.
      // Pass cert.timestamp so commit-handler / downstream derived-state
      // logic uses the BFT consensus clock, not local nowMs().
      // Return value: { committed, dropped } — see #73 below.
      const voids = det && det.voidRotations ? orderedTxs.filter(t => det.voidRotations.includes(t.tx_id)) : [];
      const applyResult = onOrderedTxs
        ? onOrderedTxs(orderedTxs, voteRound, certTs, { voidRotations: voids.map(t => t.tx_id), recordsTime })
        : { committed: orderedTxs.length, dropped: 0 };
      const acceptedCount = (applyResult && Number.isFinite(applyResult.committed))
        ? applyResult.committed
        : orderedTxs.length;
      _metrics.txs_committed += acceptedCount;
      for (const t of voids) {
        if (_voidedCounted.has(t.tx_id)) continue;   // its copies in later anchors are refused too
        _voidedCounted.add(t.tx_id);
        if (_voidedCounted.size > 64) _voidedCounted.delete(_voidedCounted.values().next().value);
        _metrics.det_rotations_voided++;
        log.warn(`Deterministic commit: committee rotation ${t.data && t.data.rotation_number} (effective round ${t.data && t.data.effective_round}) refused: no wave before its effective round could commit`);
      }

      // §15 + §14 commit checkpoint — gated on ACCEPTED-tx count, not
      // ordered-tx count (#73). A rotation cycle that emits N tx
      // proposals where commit-handler accepts 0 (e.g., duplicate
      // rotation_number) must NOT inflate the commits table with a
      // no-state-change row whose state_merkle_root equals the previous
      // commit's. Without this gate, snapshot bundles bloat with rejected-
      // only commit rows and operators see "1 user action → N commits"
      // confusion. consensus_index still ticked above (every successful
      // anchor commit), so monotonicity holds with gaps — `idx_commits_index`
      // UNIQUE allows that.
      //
      // Roots are computed AFTER onOrderedTxs so derived state reflects
      // this round's applied txs (state_merkle_root commits to the post-
      // state; txs_merkle_root commits to the ordered tx_ids of this
      // round only).
      //
      // Ack signers/signatures come straight from the leader's anchor
      // cert. By Narwhal's 2f+1 certification rule, the anchor already
      // carries supermajority attestations over its batch hash — we
      // persist them so new joiners can verify the commit row without
      // replaying the DAG (§14 Byzantine-robust state sync).
      try {
        if (acceptedCount > 0 && dag.saveCommit) {
          const stateRoot = dag.stateRoot();
          const txsRoot = computeTxsMerkleRoot(orderedTxs);
          const acks = leaderCert.acknowledgments || [];
          const ackSignerIds = acks.map(a => a.acker_node_id);
          const ackSignatures = acks.map(a => a.signature);
          // BFT-Time: persist each ack's `signed_at` alongside the
          // signature in the SAME order as ack_signer_ids/ack_signatures.
          // Snapshot replay reconstructs the payload as
          // `ack:${batch_hash}:${signer}:${signed_at}` and verifies
          // against the signer's pubkey — without this, joiners can't
          // verify any commit's acks once the source cert is GC'd.
          const ackSignedAts = acks.map(a => a.signed_at);

          dag.saveCommit({
            round: voteRound,
            anchor_cert_hash: leaderCert.hash,
            // #50: persist the anchor cert's batch_hash directly so the
            // commit row stays self-contained for snapshot verification
            // even after cert GC prunes leaderCert. Without this, idle
            // federations whose latest commit drifts past gc_depth rounds
            // become un-snapshotable (server can't reconstruct the
            // payload each ack signed: "ack:${batch_hash}:${signer}:${signed_at}").
            anchor_batch_hash: leaderCert.batch?.hash || null,
            leader_node_id: leader,
            committee: [...nodeIds].sort(),
            support_count: supportCount,
            consensus_index: _consensusIndex,
            committed_at: nowMs(),
            state_merkle_root: stateRoot,
            txs_merkle_root: txsRoot,
            ack_signer_ids: ackSignerIds,
            ack_signatures: ackSignatures,
            ack_signed_ats: ackSignedAts,
            cert_timestamp: certTs,
          });
        }
      } catch (err) {
        // Checkpoint write is best-effort — a failure here doesn't invalidate
        // the commit itself (txs already applied), but we need to know.
        log.warn(`Round ${voteRound}: commit checkpoint save failed: ${err.message}`);
      }
    }

    // BFT-Time: advance the monotonicity floor only AFTER successful commit
    // (saveCommit may have failed silently above, but the anchor was still
    // accepted by consensus — the floor advances on consensus success, not
    // on persistence success). Future rounds' anchors must beat this value.
    _lastAnchorTimestamp = certTs;
    _lastCommittedRound = voteRound;
    if (!det && Number.isFinite(activationWave()) && dag.setConsensusMeta) {
      // Node-local resume point for a restart after the activation round
      // that comes before the rule applied its first anchor (#385).
      try {
        dag.setConsensusMeta("det_prev_anchor", leaderCert.hash);
        dag.setConsensusMeta("det_prev_anchor_round", voteRound);
        dag.setConsensusMeta("det_prev_anchor_ts", certTs);
      } catch { /* best effort */ }
    }
    _pruneOrderedCache();
    _maybeRunCertGC();
    return "applied";

    // §4 + #34 + #75: rotation proposer is now boundary-fired via
    // `_processRotationBoundary` (called above when consensus_index hits
    // a boundary). Per-round proposing was removed in #75 — it caused
    // committee_history flap (#74) when nodes' local cert-history views
    // diverged across rounds. Boundary-only proposals fire exactly once
    // per rotation period from a deterministically-selected leader,
    // eliminating the multi-proposal storm.
  }

  /**
   * §4 + #34 — Option B trigger (event-driven + 7d periodic backstop).
   *
   * Compares the would-be committee (current producing set) against the
   * latest rotation in committee_history. If they differ — or if the
   * 7-day re-attestation window has elapsed since the last rotation —
   * builds and submits a COMMITTEE_ROTATION tx.
   *
   * Fires on every anchor commit where THIS node is the leader. Other
   * nodes skip; we don't want N concurrent proposals racing on every
   * wave. The leader-of-wave naturally rotates round-robin so any
   * committee member's perspective gets considered over time.
   *
   * Sig collection limitation: this MVP signs only with our own key
   * (1 sig). Works when the prev committee is a single node (quorum 1).
   * A multi-node genesis committee (founding_nodes, quorum ≥ 2) needs the
   * multi-sig rotation coordinator. For now, post-bootstrap
   * rotations propose but fail commit-handler quorum check;
   * federation continues running with the rotation 1 committee.
   */
  function _maybeProposeCommitteeRotation(boundaryRound, finishingRotation, leader, forceLeader = false) {
    if (!dag.getLatestRotation || !dag.getCommitteeRotation) return;  // chain-of-trust not wired
    if (!proposer || !proposer.nodeId) return;
    // Boundary-leader gate: only the anchor leader at the boundary fires.
    // Deterministic across nodes (every node sees the same anchor leader
    // at the same consensus_index), so exactly one rotation tx is
    // proposed under healthy conditions.
    //
    // forceLeader=true bypasses the gate (tryRotationProposal recovery
    // path). Multi-proposer race is safe: rotation-coordinator's multi-
    // aggregator submits when ANY node hits quorum, and commit-handler
    // dedupes on rotation_number.
    if (!forceLeader && proposer.nodeId !== leader) return;

    // None in the 2 x LEAD rounds before the deterministic-commit activation: committed on either side
    // of it, a rotation would meet two lead rules (business-rules refuses one taking effect there too).
    const holdLead = CONSENSUS.ROTATION_ACTIVATION_LEAD_ROUNDS;
    if (!activeAtRound(boundaryRound) && activeAtRound(boundaryRound + 2 * holdLead)) {
      log.info(`Rotation not proposed at round ${boundaryRound}: within ${2 * holdLead} rounds before the deterministic-commit activation`);
      return;
    }

    const latest = dag.getLatestRotation();
    if (!latest) return;  // initDAG bootstrap should've written rotation 0; defensive

    // Compute next rotation's committee deterministically from the
    // just-finished rotation's participation tally + genesis. Every
    // node computes the same answer from the same bit-identical
    // rotation_participation rows.
    const newCommittee = computeNextRotationCommittee(dag, finishingRotation);
    if (newCommittee.length === 0) {
      log.warn(`Rotation ${latest.rotation_number + 1}: cannot propose — empty next committee (no qualifying nodes)`);
      return;
    }

    // We submit a rotation tx at every epoch boundary, even if the
    // committee is unchanged (re-attestation pattern, matches Sui/Aptos).
    // The chain-of-trust walker treats consecutive identical-committee
    // rotations as a no-op transition and verifies fine. Storage cost is
    // 1 row per epoch (~1/day in production) — negligible.
    const currentNodeIds = (latest.committee || []).map(m => m.node_id).sort();
    const newNodeIds = newCommittee.map(m => m.node_id);
    const setsEqual = newNodeIds.length === currentNodeIds.length
      && newNodeIds.every((id, i) => id === currentNodeIds[i]);

    const rotation_number = latest.rotation_number + 1;
    // Activation is LEAD rounds after the boundary anchor, so the record is
    // on-chain and applied to every node's committee_history before any cert
    // at effective_round exists. Commit-handler rejects a rotation whose
    // effective_round is not in the future, so a late commit re-proposes with
    // a fresh activation instead of flipping a committee retroactively.
    // From the deterministic-commit activation a rotation must start at least
    // LEAD rounds after the anchor that commits it (business-rules), so the
    // proposal starts 2 x LEAD after the boundary: the tx then has LEAD rounds
    // to commit, as before.
    const lead = CONSENSUS.ROTATION_ACTIVATION_LEAD_ROUNDS * (activeAtRound(boundaryRound) ? 2 : 1);
    const effective_round = Math.max(
      boundaryRound + lead,
      (latest.effective_round || 0) + 2,
    );
    const payload_hash = shake256(canonicalJson({
      rotation_number, effective_round, committee: newCommittee,
    }));

    // #68 multi-sig coordination. Build a previous-committee descriptor
    // and hand the proposal off to the coordinator. The coordinator
    // broadcasts a `RotationProposal` over `tip/rotation-coordination`,
    // collects ≥ ceil(2n/3) `RotationSignature`s from the previous
    // committee, then calls `buildTxFromAggregation` (closure below) to
    // build the COMMITTEE_ROTATION tx with the aggregated sigs and
    // routes it through `proposer.submitTx`. For solo committees (n=1)
    // the proposer's own signature is the full quorum, so submission
    // happens synchronously inside `proposeRotation`.
    const prevCommitteeArr = Array.isArray(latest.committee) ? latest.committee : [];
    const prevCommitteeNodeIds = prevCommitteeArr.map(m => m.node_id);
    const prevPubkeys = {};
    for (const m of prevCommitteeArr) prevPubkeys[m.node_id] = m.public_key;

    if (!proposer.coordinator) {
      // Test/legacy mode — no coordinator wired. Fall back to single-sig
      // submission so existing harness tests still drive a rotation tx.
      // Production wiring (consensus/index.js) always provides a coordinator.
      const message = `rotation:${payload_hash}:${proposer.nodeId}`;
      const signature = mldsaSign(message, proposer.nodePrivateKey);
      const tx = buildRotationTx(
        dag,
        { rotation_number, effective_round, new_committee: newCommittee, payload_hash },
        [proposer.nodeId],
        [signature],
      );
      _metrics.committee_rotation_proposals++;
      try {
        const r = proposer.submitTx(tx);
        if (r && typeof r.catch === "function") {
          r.catch(err => log.warn(`Rotation ${rotation_number} submitTx rejected: ${(err && err.message) || err}`));
        }
        log.info(
          `Rotation ${rotation_number} proposed at round ${boundaryRound}: ` +
          `committee size ${currentNodeIds.length} → ${newCommittee.length}, ` +
          `${setsEqual ? "re-attestation (membership unchanged)" : "membership change"}, ` +
          `closing rotation ${finishingRotation} [legacy single-sig path]`
        );
      } catch (err) {
        log.warn(`Rotation ${rotation_number} submit failed synchronously: ${(err && err.message) || err}`);
      }
      return;
    }

    _metrics.committee_rotation_proposals++;
    const fired = proposer.coordinator.proposeRotation({
      rotation_number,
      effective_round,
      new_committee: newCommittee,
      payload_hash,
      prevCommitteeNodeIds,
      prevPubkeys,
    });
    if (fired) {
      log.info(
        `Rotation ${rotation_number} proposed at round ${boundaryRound}: ` +
        `committee size ${currentNodeIds.length} → ${newCommittee.length}, ` +
        `${setsEqual ? "re-attestation (membership unchanged)" : "membership change"}, ` +
        `closing rotation ${finishingRotation}`
      );
    }
  }

  /**
   * #75 — Rotation boundary handler. Fires on every anchor commit where
   * a time-boundary crossing (see the detection block in the commit path). The
   * boundary is deterministic (consensus_index is bit-identical across
   * all nodes), so every node enters this function at the same logical
   * point — even if their wall-clocks differ by milliseconds.
   *
   * What we do here:
   *   1. Compute the next rotation's committee from the just-finished
   *      rotation's participation tally. Rule:
   *        admit(id) := registered ∧ (
   *                       id ∈ genesis_committee
   *                       OR  presence buckets ≥ ceil(maxBuckets *
   *                                           MIN_PARTICIPATION_PCT/100)
   *                     )
   *      Where count comes from the bit-identical rotation_participation
   *      table — same on every node, so every node's `next_committee` is
   *      bit-identical too.
   *
   *   2. Compare to the latest committed rotation's committee. If
   *      different, the deterministic leader (this anchor's leader_node_id)
   *      submits a single COMMITTEE_ROTATION tx via the existing
   *      `_maybeProposeCommitteeRotation` flow. Other nodes don't fire
   *      duplicates — the leader gate prevents the multi-proposal storm
   *      that drove #74's flap.
   *
   *   3. Prune old participation rows (keep last 3 rotations for audit).
   *
   * Step 5 of #75 wires the rotation submission. This commit lands the
   * boundary detection + tally read; submission still goes through the
   * existing per-round proposer until step 5 cuts it over.
   *
   * @param {number} boundaryIdx  consensus_index at the detection anchor
   * @param {number} voteRound    bullshark round when this anchor committed (for logging)
   */
  /**
   * #75 atomic boundary — try to submit the next rotation's COMMITTEE_ROTATION
   * tx. Called from inside the submission window (LEAD anchors before each
   * boundary) on every anchor commit, so multiple leaders across consecutive
   * anchors get a chance — natural fallback if any one is offline.
   *
   * Caller passes `finishingRotation` explicitly (computed from the current
   * cs_idx + LEAD), so this function doesn't need to derive it from
   * `boundaryIdx` (which under the window model is a SUBMISSION-window
   * cs_idx, not necessarily a boundary cs_idx).
   *
   * Pruning of old participation rows is now done by the caller at the
   * actual boundary (cs_idx % INTERVAL == 0), separately from submission.
   */
  // Epoch time slice (0..BUCKETS-1) of a BFT timestamp; presence in distinct
  // slices is the committee-admission signal.
  function _participationBucket(ts) {
    const dur = CONSENSUS.EPOCH_DURATION_MS;
    const buckets = CONSENSUS.EPOCH_PARTICIPATION_BUCKETS;
    if (!Number.isFinite(ts) || ts <= 0 || !dur || !buckets) return 0;
    const off = ((ts - CONSENSUS.BFT_TIME_GENESIS_MS) % dur + dur) % dur;
    return Math.min(buckets - 1, Math.floor(off / (dur / buckets)));
  }

  // Rotation active at a round, resolved from committee_history (record-based).
  function _rotationNumberAt(round) {
    const rot = (typeof dag.getCommitteeAtRound === "function") ? dag.getCommitteeAtRound(round) : null;
    return rot ? rot.rotation_number : 0;
  }

  function _processRotationBoundary(boundaryIdx, voteRound, leader, finishingRotation) {
    if (finishingRotation == null || finishingRotation < 0) return;

    log.debug(
      `Rotation submission attempt at consensus_index=${boundaryIdx} (round ${voteRound}): ` +
      `closing rotation ${finishingRotation}, opening rotation ${finishingRotation + 1}`
    );

    try {
      _maybeProposeCommitteeRotation(voteRound, finishingRotation, leader);
    } catch (err) {
      log.warn(`Rotation submission at cs_idx=${boundaryIdx}: rotation submit threw — ${err.message}`);
    }
  }

  /**
   * Cert GC (§2 in narwhal-parity-gap.md). Pruned cadence: every
   * GC_INTERVAL_COMMITS consensus commits, drop every cert with
   * `round < lastCommittedRound - GC_DEPTH` from the SQLite certs table.
   *
   * Safety:
   *   - Commits checkpoint table (§15) survives — one row per real
   *     commit with anchor_cert_hash, committee, state_merkle_root.
   *     Audit queries ("what happened at round R") still work without
   *     the cert body.
   *   - Transactions table is NOT pruned. Every committed tx lives
   *     there forever as the authoritative state-of-record.
   *   - Derived state tables (identities, content, scores) untouched.
   *   - GC_DEPTH default 500 = ~17 min at 2s rounds, enough for
   *     active consensus parent refs, cert waiter, brief-offline
   *     recovery. Longer gaps are handled by §14 snapshot-sync
   *     (fresh joiners) and §7 anti-entropy (briefly-offline nodes).
   *
   * Throttled to avoid SQLite churn: only runs on every Nth commit
   * (GC_INTERVAL_COMMITS default 10), so ~20-60s between prune calls
   * depending on commit rate.
   */
  let _lastLoggedPinFloor = 0;

  function _maybeRunCertGC() {
    const interval = CONSENSUS.GC_INTERVAL_COMMITS;
    if (!interval || interval <= 0) return;
    if (_metrics.anchors_committed % interval !== 0) return;

    const gcDepth = CONSENSUS.GC_DEPTH;
    if (!gcDepth || gcDepth <= 0) return;

    // Retention is the larger of the genesis depth and the node-local floor.
    const retainRounds = Math.max(gcDepth, Number(CONSENSUS.CERT_RETENTION_MIN_ROUNDS || 0));
    let cutoff = _lastCommittedRound - retainRounds;
    if (cutoff <= 0) return;
    // A joiner mid-download still needs every cert after its snapshot's tail.
    const floor = typeof certRetentionFloor === "function" ? Number(certRetentionFloor() || 0) : 0;
    if (floor > 0 && floor < cutoff) {
      if (floor !== _lastLoggedPinFloor) {
        log.info(`Cert GC: retention held at round ${floor} for a joiner still catching up (window would be ${cutoff})`);
        _lastLoggedPinFloor = floor;
      }
      cutoff = floor;
    } else if (_lastLoggedPinFloor !== 0) {
      _lastLoggedPinFloor = 0;
    }

    try {
      if (typeof dag.pruneCertificatesBefore !== "function") return;
      _recordUnorderedBeforePrune(cutoff);
      const n = dag.pruneCertificatesBefore(cutoff);
      _metrics.gc_runs++;
      if (n > 0) {
        _metrics.certs_pruned += n;
        // Keep the sync-handler's cert-DAG merkle GC-aligned with the live set.
        if (typeof onCertsPruned === "function") {
          try { onCertsPruned(); } catch (err) { log.warn(`onCertsPruned hook failed: ${err.message}`); }
        }
        log.info(`Cert GC: pruned ${n} certs with round < ${cutoff} (retaining last ${retainRounds} rounds)`);

        // Reclaim freed SQLite pages back to the filesystem. Without this
        // the DB file keeps growing even with row count bounded — DELETE
        // only returns pages to the internal free-list. Bounded to 1000
        // pages per call (~4 MB) to cap the blocking time at tens of ms.
        // Best-effort: MemoryStore is a no-op, and a failure here doesn't
        // invalidate the prune — accounted in gc_failures so ops can see.
        try {
          if (typeof dag.incrementalVacuum === "function") {
            dag.incrementalVacuum(1000);
          }
        } catch (err) {
          _metrics.gc_failures++;
          log.warn(`Cert GC: incremental_vacuum failed: ${err.message}`);
        }
      }
    } catch (err) {
      _metrics.gc_failures++;
      log.warn(`Cert GC prune failed at cutoff ${cutoff}: ${err.message}`);
    }
  }

  /**
   * Before certificates below `cutoff` are pruned, record every tx in THIS
   * node's own certificates there that was never committed and never
   * rejected. Such a tx was accepted here, sealed, and no committed anchor
   * reached it; once the certificate is gone it would vanish with no trace
   * (the 2026-11-10 loss). Own certificates only: the node that accepted a tx
   * is the one asked about it, and one indexed read per round keeps this off
   * the consensus thread's budget. Scans only the rounds since the previous
   * sweep; the first sweep after boot looks back a bounded window, since older
   * certificates were pruned by the previous process. A tx still waiting in
   * the mempool (requeued) is left alone. Rows land in the node-local
   * tx_rejections table, never in the state root.
   */
  function _recordUnorderedBeforePrune(cutoff) {
    const selfId = proposer && proposer.nodeId;
    if (!selfId || typeof dag.getCertificateByAuthorRound !== "function") return 0;
    const from = _lastSweptCutoff > 0 ? _lastSweptCutoff : Math.max(1, cutoff - 1000);
    if (cutoff <= from) return 0;
    let recorded = 0;
    try {
      for (let round = from; round < cutoff; round++) {
        const cert = dag.getCertificateByAuthorRound(selfId, round);
        if (!cert) continue;
        for (const tx of (cert.batch && cert.batch.txs) || []) {
          if (!tx || !tx.tx_id) continue;
          if (dag.getTx(tx.tx_id)) continue;
          if (typeof dag.getTxRejection === "function" && dag.getTxRejection(tx.tx_id)) continue;
          if (typeof dag.getMempoolTx === "function" && dag.getMempoolTx(tx.tx_id)) continue;
          _persistRejection(tx, TX_REJECTION_REASON.SEALED_NEVER_COMMITTED,
            `certificate from ${cert.author_node_id} at round ${cert.round} was pruned before this record was committed: no committed anchor reached it, or its signature no longer counted at the commit`,
            { round: cert.round });
          recorded++;
        }
      }
      _lastSweptCutoff = cutoff;
    } catch (err) {
      log.warn(`Cert GC: unordered-tx sweep failed below ${cutoff}: ${err.message}`);
    }
    if (recorded > 0) {
      _metrics.gc_unordered_txs_recorded += recorded;
      log.warn(`Cert GC: recorded ${recorded} never-committed tx(s) as sealed_never_committed before pruning below round ${cutoff}`);
    }
    return recorded;
  }

  /**
   * Prune _orderedCertHashes to prevent unbounded memory growth.
   * Keeps only the most recent hashes up to CONSENSUS.ORDERED_HASH_CACHE_SIZE.
   */
  function _pruneOrderedCache() {
    const maxSize = CONSENSUS.ORDERED_HASH_CACHE_SIZE;
    if (_orderedCertHashes.size <= maxSize) return;
    const excess = _orderedCertHashes.size - maxSize;
    const iter = _orderedCertHashes.values();
    for (let i = 0; i < excess; i++) {
      _orderedCertHashes.delete(iter.next().value);
    }
  }

  /**
   * Check if a certificate (or its ancestors) references a specific cert hash.
   * Iterative DFS with visited set — safe for deep DAGs, no stack overflow.
   *
   * @param {Object} cert        Certificate to check
   * @param {string} targetHash  Hash we're looking for
   * @param {number} targetRound Round of the target (stop searching below this)
   * @returns {boolean}
   */
  function _referencesAncestor(cert, targetHash, targetRound) {
    const visited = new Set();
    const stack = [cert];

    while (stack.length > 0) {
      const current = stack.pop();
      if (!current || !current.hash || visited.has(current.hash)) continue;
      visited.add(current.hash);

      const parents = current.parent_hashes || [];
      if (parents.includes(targetHash)) return true;

      // Don't descend below target round
      if (current.round <= targetRound) continue;

      for (const parentHash of parents) {
        if (visited.has(parentHash)) continue;
        try {
          const parentCert = dag.getCertificate(parentHash);
          if (parentCert) stack.push(parentCert);
        } catch (err) {
          log.warn(`Failed to read parent cert ${parentHash.slice(0, 16)}: ${err.message}`);
        }
      }
    }

    return false;
  }

  /**
   * Walk the cert DAG from an anchor, collecting newly-anchored certs.
   * BFS walk; uses `_orderedCertHashes` to skip certs already collected
   * by a previous anchor commit. Marks each new cert in the set as a
   * side effect so subsequent anchors don't re-collect.
   *
   * Returns certs sorted deterministically (round ASC, author ASC).
   * Used by:
   *   - _checkAnchorCommit: extracts txs from collected certs directly
   *     for ordering (inline — see #75 walk path).
   *   - #75 participation increment: each anchored cert's author +
   *     ack-signers contribute to rotation_participation. Walking the
   *     DAG (not just leaderCert.acknowledgments) closes the small-
   *     committee admission gap: a node not yet in committee whose
   *     certs appear as parents of the leader's anchor still gets
   *     counted, so it can accumulate participation toward the
   *     threshold for next-rotation admission.
   */
  function _walkAnchoredCertChain(anchorCert) {
    const toVisit = [anchorCert];
    const visited = new Set();
    const collectedCerts = [];
    const missingHashes = new Set();
    let missingMinRound = Infinity;   // lowest round a missing parent can be at

    while (toVisit.length > 0) {
      const cert = toVisit.shift();
      if (!cert || !cert.hash || visited.has(cert.hash)) continue;
      visited.add(cert.hash);

      // Stop at the committed frontier: an already-ordered cert's ancestry is
      // already ordered, and certs below it have been GC'd. Descending further
      // records those GC'd certs as false "missing" gaps and parks the commit
      // forever (the sub-quorum halt observed on a single-node loss).
      if (_orderedCertHashes.has(cert.hash)) continue;
      collectedCerts.push(cert);

      for (const parentHash of (cert.parent_hashes || [])) {
        if (visited.has(parentHash)) continue;
        try {
          const parentCert = dag.getCertificate(parentHash);
          if (parentCert) {
            toVisit.push(parentCert);
          } else {
            // Parent not locally available — record as missing.
            // Don't silently truncate; the caller decides whether to defer.
            missingHashes.add(parentHash);
            if (cert.round - 1 < missingMinRound) missingMinRound = cert.round - 1;
          }
        } catch (err) {
          log.warn(`Failed to read parent cert ${parentHash.slice(0, 16)}: ${err.message}`);
        }
      }
    }

    // Only mark ordered if DAG is complete — prevents partial walks from
    // poisoning the set and blocking a future complete walk.
    if (missingHashes.size === 0) {
      for (const cert of collectedCerts) {
        _orderedCertHashes.add(cert.hash);
      }
    }

    collectedCerts.sort((a, b) => {
      if (a.round !== b.round) return a.round - b.round;
      return a.author_node_id.localeCompare(b.author_node_id);
    });

    return { certs: collectedCerts, missingHashes, missingMinRound };
  }

  /**
   * Get the leader node for a given round.
   *
   * Narwhal/Bullshark groups rounds into waves of 2 (propose + vote). Leader
   * rotates per wave, not per round — this guarantees every node gets a turn
   * regardless of N. A per-round formula biases for even N (only nodes at
   * even indices ever lead, since anchors run on odd propose rounds and
   * `(odd - 1) % even_N` only yields even residues).
   *
   * @param {number} round
   * @returns {string|null}
   */
  function _markAnchorHistoryOrdered(voteRound) {
    const proposeRound = voteRound - 1;
    const leader = proposeRound >= 1 ? _getLeader(proposeRound) : null;
    let anchor = null;
    try { anchor = leader ? dag.getCertificateByAuthorRound(leader, proposeRound) : null; } catch { anchor = null; }
    const stack = anchor ? [anchor] : [];
    while (stack.length > 0) {
      const cert = stack.pop();
      if (!cert || _orderedCertHashes.has(cert.hash)) continue;
      _orderedCertHashes.add(cert.hash);
      for (const parentHash of cert.parent_hashes || []) {
        let parent = null;
        try { parent = dag.getCertificate(parentHash); } catch { parent = null; }   // below the window: ordered long ago
        if (parent) stack.push(parent);
      }
    }
  }

  /** The anchor (leader certificate) of the wave whose vote round is `voteRound`, if stored. */
  function _anchorAt(voteRound) {
    const proposeRound = voteRound - 1;
    const leader = proposeRound >= 1 ? _getLeader(proposeRound) : null;
    try { return leader ? dag.getCertificateByAuthorRound(leader, proposeRound) : null; } catch { return null; }
  }

  function _getLeader(round) {
    // Committee is wave-stable, so use this round's wave to pick leader
    // consistently across both propose and vote rounds of the wave.
    const nodeIds = getNodeIds(round);
    if (!nodeIds || nodeIds.length === 0) return null;
    const wave = Math.floor((round - 1) / 2);
    return nodeIds[wave % nodeIds.length];
  }

  /**
   * Force a rotation-proposal attempt, bypassing the leader gate so any
   * online prev-committee member can try. Recovery/test hook: the healthy
   * path is the boundary re-firing at every anchor; this exists for
   * operator tooling and deadlock drills. rotation-coordinator's multi-
   * aggregator + commit-handler's rotation_number dedup ensure exactly
   * one tx commits.
   *
   * Defensive re-check: if the rotation has just landed in the DAG
   * (callback firing race with commit-handler), no-op.
   */
  function tryRotationProposal(currentRound, missingRotation) {
    if (!proposer || !proposer.nodeId) return;
    const latest = dag.getLatestRotation();
    const latestNum = latest ? latest.rotation_number : 0;
    if (missingRotation <= latestNum) return; // rotation already landed
    if (missingRotation !== latestNum + 1) return; // only ever propose latest+1
    try {
      // Drop expired in-flight first so a wedged proposal is rebuilt fresh this
      // retry instead of re-broadcast stale; runs on every paused node so it self-heals.
      proposer.coordinator?.pruneExpired?.();
      _maybeProposeCommitteeRotation(currentRound, latestNum, proposer.nodeId, /* forceLeader */ true);
    } catch (err) {
      log.warn(`tryRotationProposal: threw — ${(err && err.message) || err}`);
    }
  }

  /**
   * Called by narwhal whenever a certificate is persisted to the DAG.
   * If there is a parked anchor commit waiting on this cert hash, remove
   * it from the missing set and immediately retry the commit if complete.
   */
  /**
   * Missing parents can land through catch-up sync or the restart back-fill,
   * which do not call onCertSaved. Drop every missing hash that is now stored
   * and resume the parked anchor when none is left. Returns true if resumed.
   */
  function recheckParkedAnchor() {
    if (!_pendingAnchorCommit) return false;
    for (const h of [..._pendingAnchorCommit.missingHashes]) {
      let present = false;
      try { present = !!dag.getCertificate(h); } catch { present = false; }
      if (present) _pendingAnchorCommit.missingHashes.delete(h);
    }
    if (_pendingAnchorCommit.missingHashes.size > 0) return false;
    const { voteRound, timer } = _pendingAnchorCommit;
    clearTimeout(timer);
    _pendingAnchorCommit = null;
    _metrics.anchors_unblocked_by_cert++;
    log.info(`Round ${voteRound}: missing parent certs back-filled, retrying anchor commit`);
    try { _checkAnchorCommit(voteRound); } catch (err) {
      log.error(`Round ${voteRound}: retry after back-fill failed: ${err.message}`);
    }
    return true;
  }

  /**
   * The gap the commit waits on, a parked anchor's or that of a decision not yet made:
   * { round, ageMs } (lowest round a missing parent can be at), or null.
   */
  // Ages use the monotonic clock: a wall clock set back must not put off the pull or hide the wait.
  function parkedAnchorGap() {
    if (!_pendingAnchorCommit && _detWait && !dag.getCertificate(_detWait.hash)) {
      return { round: _detWait.round, ageMs: performance.now() - _detWait.since };
    }
    if (!_pendingAnchorCommit || !Number.isFinite(_pendingAnchorCommit.missingMinRound)) return null;
    return { round: _pendingAnchorCommit.missingMinRound, ageMs: performance.now() - _pendingAnchorCommit.parkedAt };
  }

  function onCertSaved(certHash) {
    if (!_pendingAnchorCommit) return;
    if (!_pendingAnchorCommit.missingHashes.has(certHash)) return;
    _pendingAnchorCommit.missingHashes.delete(certHash);
    if (_pendingAnchorCommit.missingHashes.size === 0) {
      const { voteRound, timer } = _pendingAnchorCommit;
      clearTimeout(timer);
      _pendingAnchorCommit = null;
      _metrics.anchors_unblocked_by_cert++;
      log.info(`Round ${voteRound}: all missing parent certs arrived — retrying anchor commit`);
      try { _checkAnchorCommit(voteRound); _detDrain(); } catch (err) {
        log.error(`Round ${voteRound}: retry after cert arrival failed: ${err.message}`);
      }
    }
  }

  return {
    onRoundComplete,
    driveCommit,
    onCertSaved,
    recheckParkedAnchor,
    parkedAnchorGap,
    tryRotationProposal,

    /** #68 — multi-sig rotation coordinator (null in legacy/test mode) */
    rotationCoordinator: () => (proposer && proposer.coordinator) || null,

    /** Get the leader for a specific round */
    getLeader: _getLeader,

    /** Test hook: the anchored-cert ancestry walk (committed-frontier bound). */
    _walkAnchoredCertChain,

    /** Test hook: the no-loss sweep that runs just before cert GC prunes. */
    _recordUnorderedBeforePrune,

    /** Get the last committed round */
    lastCommittedRound: () => _lastCommittedRound,
    /** The round this process's own ordering began at: where it resumed, or its last snapshot. */
    orderingBaseRound: () => _orderingBaseRound,
    // The last applied anchor's time under the deterministic rule, for a snapshot header; 0 before it.
    detLastAnchorTime: () => (_lastCommittedRound >= 2 * activationWave() + 2 ? _lastAnchorTimestamp : 0),

    pauseOrdering() { _orderingPaused = true; },

    /** Resume after an install and commit, in order, the anchors that arrived meanwhile. */
    resumeOrdering(uptoRound) {
      _orderingPaused = false;
      return driveCommit(uptoRound);
    },

    orderingPaused: () => _orderingPaused,

    /**
     * Mark all certificates up to a round as already ordered.
     * Called after certificate sync + tx replay so Bullshark
     * doesn't re-commit txs that were already applied.
     */
    markOrderedUpTo(round) {
      // Iterate actual certs (O(certs)), not rounds 1..round: a fresh joiner jumps
      // its counter ~600k rounds with a handful of certs, and the per-round scan
      // pinned the event loop at 100% and starved the snapshot install (2026-07-08).
      const startRound = Math.max(1, _lastCommittedRound + 1);
      if (round >= startRound && typeof dag.iterateCertsByRoundRange === "function") {
        for (const cert of dag.iterateCertsByRoundRange(startRound, round)) {
          _orderedCertHashes.add(cert.hash);
        }
      }
      if (round > _lastCommittedRound) _lastCommittedRound = round;
      log.info(`Bullshark: marked certificates as ordered up to round ${round}`);
    },

    /**
     * Adopt peer's bullshark consensus_index after a snapshot install.
     * Monotonic — only advances forward. Persisted via consensus_meta
     * so subsequent restarts pick up the inherited value.
     *
     * Called by peer-sync.js tryFastSyncSnapshot after the snapshot's
     * verified to install peer's anchor counter, putting the joiner
     * on the same network-wide counter as peer (Cosmos/Sui/Aptos
     * pattern) instead of each node tracking its own local value.
     */
    setConsensusIndex(value) {
      const n = Number(value) || 0;
      if (n <= _consensusIndex) return _consensusIndex;
      _consensusIndex = n;
      if (dag.setConsensusMeta) {
        try { dag.setConsensusMeta("last_consensus_index", _consensusIndex); }
        catch (err) { log.warn(`setConsensusIndex: consensus_meta write failed: ${err.message}`); }
      }
      log.info(`Bullshark: consensus_index advanced to ${_consensusIndex} (from snapshot peer)`);
      return _consensusIndex;
    },

    /**
     * Reset the BFT-time monotonicity floor after a snapshot install.
     * Partial commits from deferred anchor timeouts can advance the floor
     * ahead of the snapshot's actual last anchor timestamp, causing every
     * subsequent anchor to fail the monotonicity check. Re-reading from
     * dag.getLatestCommit() restores the correct floor.
     */
    resetBftTimeFloor() {
      try {
        const latestCommit = dag.getLatestCommit ? dag.getLatestCommit() : null;
        let ts = latestCommit && latestCommit.cert_timestamp ? Number(latestCommit.cert_timestamp) || 0 : 0;
        // Once an activation round is set the floor is the last applied
        // anchor's time, which an empty anchor past the last commit row
        // moves too (alignToSnapshot records it).
        if (Number.isFinite(activationWave())) {
          const detTs = Number(_lastCommittedRound >= 2 * activationWave() + 2 ? _detCursor().ts : _detMeta("det_prev_anchor_ts"));
          if (Number.isSafeInteger(detTs) && detTs > ts) ts = detTs;
        }
        if (ts > 0 && ts !== _lastAnchorTimestamp) {
          log.notice(`Bullshark: BFT-time floor reset ${_lastAnchorTimestamp} → ${ts} (post-snapshot)`);
          _lastAnchorTimestamp = ts;
        }
      } catch { /* best-effort */ }
    },

    /**
     * Cancel any pending deferred anchor commit on snapshot install.
     * After a snapshot, the pre-pause deferred timer is stale: the cert it
     * was waiting for was either covered by the snapshot (no need to commit
     * again) or is from a round where the DAG is incomplete (commits with
     * missing certs would diverge from peers). Cancelling forces Bullshark
     * to re-evaluate from the snapshot's cert DAG on the next onRoundComplete.
     */
    cancelPendingCommit(snapshotRound) {
      if (_pendingAnchorCommit) {
        log.notice(
          `Bullshark: cancelling pending commit at round ${_pendingAnchorCommit.voteRound} ` +
          `(snapshot installed to round ${snapshotRound})`
        );
        clearTimeout(_pendingAnchorCommit.timer);
        _pendingAnchorCommit = null;
      }
      // Advance _lastCommittedRound to the snapshot boundary so Bullshark
      // does not re-commit anchor waves already covered by the snapshot.
      if (snapshotRound > _lastCommittedRound) {
        _lastCommittedRound = snapshotRound;
      }
    },

    /**
     * Snapshot install: the commit frontier and anchor count become the snapshot's exactly. Anchors
     * committed past it (during the install, or on the state it replaces) commit again, or their
     * txs, pruned with the stale history, never apply. False when the store refused a part of it: a
     * restart would go on from the anchor before the install, on the state after it.
     */
    alignToSnapshot(boundaryRound, consensusIndex, lastAnchorTs = 0) {
      let stored = true;
      _resetShadow();
      if (Number.isFinite(activationWave())) {
        const w = waveOfRound(Math.max(1, Number(boundaryRound) || 0) - 1);
        if (w >= activationWave() && dag.setConsensusMeta) {
          // The cursor is the snapshot's last anchor, so a restart before the
          // next applied anchor resumes from it, not from a stale one.
          try {
            const leader = _getLeader(2 * w + 1);
            const anchor = leader ? dag.getCertificateByAuthorRound(leader, 2 * w + 1) : null;
            const latest = dag.getLatestCommit ? dag.getLatestCommit() : null;
            // The boundary anchor's time as the serving node applied it (lifted past the previous
            // anchor's); a snapshot without it falls back to the anchor's own, never below the last
            // commit row's. An empty anchor writes no commit row, so only the server knows its lift.
            const ts = Math.max(
              latest && latest.cert_timestamp ? Number(latest.cert_timestamp) : 0,
              anchor && Number.isInteger(anchor.timestamp) ? anchor.timestamp : 0,
              Number.isSafeInteger(lastAnchorTs) ? lastAnchorTs : 0,
            );
            stored = _saveDetCursor(w, anchor ? anchor.hash : "", ts > 0 ? ts : _detCursor().ts);
            // The old rule's last anchor predates the snapshot: a restart must never resume from it.
            dag.setConsensusMeta("det_prev_anchor", "");
            dag.setConsensusMeta("det_prev_anchor_round", "");
            dag.setConsensusMeta("det_prev_anchor_ts", "");
          } catch (err) { stored = false; log.warn(`alignToSnapshot: the snapshot's anchor could not be stored: ${err.message}`); }
        } else if (dag.setConsensusMeta) {
          // Before the rule a restart resumes from the snapshot's anchor (none stored: the full ordered
          // set), never from this node's last anchor before the snapshot. The rule has applied nothing in the
          // snapshot's history, so what it applied here before counts no more.
          try {
            if (_detCursorOwed || _detCursor().wave) stored = _saveDetCursor("", "", "");
            const anchor = _anchorAt(boundaryRound);
            dag.setConsensusMeta("det_prev_anchor", anchor ? anchor.hash : "");
            dag.setConsensusMeta("det_prev_anchor_round", anchor ? boundaryRound : "");
            dag.setConsensusMeta("det_prev_anchor_ts", anchor && Number.isInteger(anchor.timestamp) ? anchor.timestamp : "");
          } catch (err) { stored = false; log.warn(`alignToSnapshot: the snapshot's anchor could not be stored: ${err.message}`); }
        }
        _resetDet();
      }
      if (_pendingAnchorCommit) {
        clearTimeout(_pendingAnchorCommit.timer);
        _pendingAnchorCommit = null;
      }
      if (_lastCommittedRound > boundaryRound) {
        // Our anchors past the snapshot are not the network's, so neither is what they ordered,
        // at or below the boundary too: keep only the snapshot anchor's history, marked below.
        _orderedCertHashes.clear();
        log.notice(`Bullshark: commit frontier lowered ${_lastCommittedRound} → ${boundaryRound} to the snapshot`);
      }
      _lastCommittedRound = boundaryRound;
      _orderingBaseRound = boundaryRound;
      // Ordered at the snapshot is exactly the last anchor's causal history: marking it keeps the
      // next anchor from re-collecting shipped certs, and from skipping one only a later anchor orders.
      // Under the deterministic rule the set is rebuilt to exactly that history: a certificate
      // outside it was never ordered by the network, whatever this process marked before.
      const detAnchor = boundaryRound >= 2 * activationWave() + 2 ? _anchorAt(boundaryRound) : null;
      if (detAnchor) _rebuildOrdered(detAnchor);
      else _markAnchorHistoryOrdered(boundaryRound);
      if (consensusIndex > 0 && consensusIndex !== _consensusIndex) {
        _consensusIndex = consensusIndex;
        if (dag.setConsensusMeta) {
          try { dag.setConsensusMeta("last_consensus_index", _consensusIndex); }
          catch (err) { stored = false; log.warn(`alignToSnapshot: consensus_meta write failed: ${err.message}`); }
        }
      }
      return stored;
    },

    /** Stats for monitoring */
    stats: () => ({
      commitWaitingMs: parkedAnchorGap()?.ageMs || 0,
      lastCommittedRound: _lastCommittedRound,
      orderedCertificates: _orderedCertHashes.size,
      nodeCount: getNodeIds().length,
      consensusIndex: _consensusIndex,
      metrics: { ..._metrics },
      shadow: _shadow ? { ..._shadow.stats(), compare: { ..._shadowCmp }, reconciled_wave: _shadowReconciledWave } : null,
      deterministic: Number.isFinite(activationWave()) ? {
        activation_wave: activationWave(),
        binding_round: bindingRound(),
        records_round: recordsRound(),
        binding_wave: bindingWave(),
        last_applied_wave: _detLastAppliedWave,
        queued: _detQueue.length,
        decider: _detDecider ? _detDecider.stats() : null,
      } : null,
    }),

    /** Test hook: the rotation-free check that lets the rule decide past its window. */
    _chainIsRotationFree,

    /** Recent anchors applied under the deterministic rule (oldest first). */
    detAppliedAnchors: () => _detApplied.map(a => ({ ...a })),

    /** Fingerprint of the shadow rule's decisions over [fromWave, toWave]. */
    shadowDigest: (fromWave, toWave) => (_shadow ? _shadow.digest(fromWave, toWave) : null),
  };
}

module.exports = { createBullshark };
