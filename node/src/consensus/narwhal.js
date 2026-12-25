/**
 * @file @tip-protocol/node/src/consensus/narwhal.js
 * @description Narwhal data availability layer for TIP consensus.
 *
 * Continuous-production design (reference Narwhal-faithful):
 *   - While running, every round produces a batch + cert (empty ok), no idle
 *   - Chain is always extended so late-arriving peer certs can self-heal
 *   - CertificateWaiter parks peer certs whose parents are missing in our DAG
 *     and reprocesses them once the parents land
 *
 * Each round:
 *   1. Drain txs from mempool → create Batch → broadcast on MEMPOOL topic
 *   2. Receive batches from peers → send BatchAck on CONSENSUS topic
 *   3. Collect 2/3+ BatchAcks → create Certificate → broadcast on CERTIFICATES topic
 *   4. Collect 2/3+ Certificates → advance to next round → notify Bullshark
 *   5. Immediately begin next round after a short inter-round delay
 *
 * Message routing:
 *   MEMPOOL topic     → Batch messages
 *   CONSENSUS topic   → BatchAck messages
 *   CERTIFICATES topic → Certificate messages
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const { nowMs } = require("../../../shared/time");
const { safeSetInterval } = require("../safe-timer");

const { CONSENSUS } = require("../../../shared/protocol-constants");
const { SNAPSHOT_INSTALL_MARKER_KEY, REPLAY_DUE_META_KEY, BATCH_TX_SOFT_CAP, BATCH_TIME_MAX_AHEAD_MS, GOSSIP_STALE_CERT_ROUNDS, TX_REJECTION_UNJUDGED, TX_TYPES } = require("../../../shared/constants");
const { requeueActive } = require("./sealed-requeue-gate");
const {
  createBatch, verifyBatch,
  createBatchAck, verifyBatchAck,
  createCertificate,
  computeQuorum, bftHaltThreshold,
  parentsBoundAt,
  recordProblem,
  messageProblem,
} = require("./certificate");
const {
  serializeBatch, deserializeBatch,
  serializeCertificate, deserializeCertificate,
} = require("./certificate-codec");
const { encode, decode, bytesToHex, hexToBytes } = require("../network/proto");
const { createCertGate } = require("./cert-gate");
const { activeAtRound, recordsBoundAtRound } = require("./deterministic-commit");
const { verifyTxId } = require("../../../shared/crypto");
const { quorumSize } = require("../../../shared/quorum");
const { parentQuorumRefusal, hasParentQuorum: _parentsHoldQuorum } = require("./parent-quorum");
const { getLogger } = require("../logger");

const log = getLogger("tip.narwhal");

// #64: rate-limit the late-batch ack WARN. ~60 rounds ≈ 1 minute at the
// default 1s round budget — short enough that a sustained pathology
// (mis-sized horizon, persistently lagging peer) is still visible
// within a few minutes, long enough that warm-up doesn't flood.
const LATE_BATCH_LOG_INTERVAL_ROUNDS = 60;

// Sealed-but-never-committed recovery (2026-11-10: two REGISTER_CONTENT txs
// were accepted with 202, sealed into the seed's own certificate, and lost
// because no committed anchor ever reached that certificate).
//
// A certificate is committed only when a later committed anchor reaches it
// through parent links (always round-1 parents). If peers moved on before our
// certificate reached them and we then skipped a round, nothing links it and
// its txs never commit. We requeue such txs once enough rounds have passed
// that the original would normally have been committed (6x the late-ack
// window, at least 30 rounds).
//
// The original can still be ordered later (for example after a network stall),
// so the same tx_id may ride two certificates. Across anchors commit-handler
// already skips a tx in the DAG; inside one anchor it skips the second copy
// from the activation on (sealed-requeue-gate.js). Requeue therefore runs only
// from that activation, never before.
function _requeueAfterRounds() { return Math.max(30, 6 * (CONSENSUS.VOTES_RETENTION_ROUNDS || 5)); }
// Requeues per tx. After that the tx is left alone; if it never commits, the
// cert GC sweep (bullshark) records it as sealed_never_committed.
const SEALED_REQUEUE_MAX_ATTEMPTS = 3;
// From the binding round a batch fixes its parents when it is made. A slow
// node's certificate that lands after the others made their next batches is
// named by none of them, and once the slow node skips a round its own next
// certificate cannot name it either (parents are always round - 1), so no
// anchor reaches it. Waiting 30 rounds and resending it in the slow node's
// next certificate, which tends to land late in the same way, lost records
// after three tries (far node, 3 nodes). So, from the binding round, an own
// certificate is checked once, UNREACHABLE_CHECK_ROUNDS rounds after its
// round: when no certificate of another committee member at the newest full
// round reaches it through parent links, its open txs go back to the front
// of the mempool at once, into this node's next batch. Every certificate
// that carries them again is checked the same way, up to
// UNREACHABLE_REQUEUE_MAX_ATTEMPTS requeues per tx; past those its certificate
// waits for the 30-round requeue, for as long as none is reached. If a late certificate
// still names the old one, the second copy is skipped at commit, as for the
// 30-round requeue. A certificate found reached is left to the 30-round
// requeue.
const UNREACHABLE_CHECK_ROUNDS = 3;
const UNREACHABLE_CHECK_MAX_SPAN = 64;
const UNREACHABLE_REQUEUE_MAX_ATTEMPTS = 64;

/**
 * Create the Narwhal data availability layer.
 *
 * @param {Object} options
 * @param {Object} options.dag            DAG store (for persisting certificates)
 * @param {Object} options.mempool        Mempool instance
 * @param {Object} options.network        libp2p network node
 * @param {Object} options.config         Node config (nodeId, keys, etc.)
 * @param {Function} options.getNodeKey   (nodeId) => publicKey from node registry
 * @param {Function} options.getNodeCount () => total registered node count
 * @param {Function} options.onCommit     (certificates, round) => called when round commits
 * @returns {Object} Narwhal instance
 */
function createNarwhal({ dag, mempool, network, config, getNodeKey, getNodeCount, getCommittee, onCommit, onCertSaved, fetchCertificates, isPeerDivergent, peerJoinState, divergentPeers, cryptoPool, preVerifyTxs, certGate }) {
  const _getCommittee = typeof getCommittee === "function" ? getCommittee : () => [];
  // One certificate check for gossip, sync and snapshot (cert-gate.js).
  const _certGate = certGate || createCertGate({ getCommittee: _getCommittee, getNodeKey, cryptoPool });
  const _onCertSaved = typeof onCertSaved === "function" ? onCertSaved : () => { };
  let _currentRound;
  try { _currentRound = dag.getLatestRound() + 1; } catch { _currentRound = 1; }
  let _running = false;
  // From the activation: rounds below this lost their votes_seen rows. A restart can rejoin a lower
  // round (_joinRound), so the floor is stored and nothing below it is signed again.
  const VOTES_FLOOR_META_KEY = "narwhal_votes_floor";
  let _votesFloor = 0;
  try {
    const f = Number(typeof dag.getConsensusMeta === "function" ? dag.getConsensusMeta(VOTES_FLOOR_META_KEY) : 0);
    if (Number.isSafeInteger(f) && f > 0) _votesFloor = f;
  } catch { _votesFloor = 0; }

  // Tri-state join FSM.
  //   syncing      — installing snapshot; no reception, no production.
  //   catching_up  — snapshot verified, pulling cert tail; receives + parks
  //                  consensus messages but does NOT produce certs.
  //   ready        — caught up + state-root matches 2f+1; cert production on.
  // External callers transition via markSnapshotInstalled / markCaughtUp.
  let _joinState = "ready";
  // Records waiting in the mempool do not age while this node cannot batch them.
  function _setJoinState(state) {
    _joinState = state;
    if (state === "ready") { if (typeof mempool.resumeExpiry === "function") mempool.resumeExpiry(); }
    else if (typeof mempool.pauseExpiry === "function") mempool.pauseExpiry();
  }
  // Wall-clock when we entered syncing / catching_up. Sticky on repeat
  // entries; cleared on exit. The watchdog and halt detector both read
  // these to bound how long we can sit in a non-ready state.
  let _syncEnteredAt = 0;
  let _catchingUpEnteredAt = 0;
  // Peer's committed_round at snapshot-install time — the round the cert
  // tail must reach before catching_up can promote to ready. Anti-entropy
  // reads this to decide "is the tail closed?".
  let _catchUpTarget = 0;
  let _roundTimer = null;                           // per-round liveness timeout
  let _retryTimer = null;                           // retry while stuck below quorum
  // Counts every retry tick (round-timer expiry + each _scheduleRetry fire).
  // Reset to 0 on every round advance so retries are per-stuck-round, not cumulative.
  let _retryCount = 0;
  let _nextRoundTimer = null;                       // inter-round scheduler

  // Per-round state
  let _myBatch = null;
  const _peerBatches = new Map();                   // nodeId → batch
  const _batchAcks = new Map();                     // batchHash → [ack, ack, ...]
  const _roundCertificates = new Map();             // nodeId → certificate
  let _myCertificateCreated = false;

  // Own certificates that carried txs and are not yet committed. Checked on
  // every round advance; txs still uncommitted after _requeueAfterRounds() go
  // back to the front of the mempool (see the constants above). Rebuilt from
  // the stored certificates at start, so a restart does not forget them.
  const _sealedAwaiting = new Map();                // certHash → { round, txs, reachChecked? }
  // After a snapshot install: this node's records the install removed, by the certificate they were in,
  // oldest first. A later one can need an earlier one committed before it (a revocation and its
  // identity), so one certificate's records go back at a time (_releaseReplay). The records wait in the
  // stored mempool only, their order in REPLAY_META_KEY, and how far it came in REPLAY_AT_META_KEY.
  // An install in progress sets REPLAY_DUE_META_KEY, so a stop before this node looked makes the next start look.
  const REPLAY_META_KEY = "narwhal_replay", REPLAY_AT_META_KEY = "narwhal_replay_at";
  let _replay = [];                                 // [{ round, txs }]
  let _replayOut = null;                            // { entry, spent }: put back, not settled yet; spent = ids given up
  let _replayDone = 0;                              // how many of the stored list are through
  const _requeueAttempts = new Map();               // txId → requeues so far
  const _unreachableRequeues = new Map();           // txId → requeues after an unreachable certificate

  // CertificateWaiter: peer certs whose parent hashes aren't in our DAG yet.
  // Parked on receive, reprocessed when the missing parent lands. Guarantees
  // no peer cert is silently dropped for arriving before its parents.
  const _pendingCerts = new Map();                  // certHash → { cert, missing: Set<parentHash> }
  const _pendingByParent = new Map();               // parentHash → Set<certHash>
  // From the activation an acker signs a batch only once every parent it
  // names is stored. A batch waiting for them: key "round|author" (the first
  // batch seen for the key; a second one is the author's equivocation).
  const _batchesAwaitingParents = new Map();        // key → { round, author, hash, data, missing: Set<parentHash> }
  let _parkedBatchDrainQueued = false;
  // From the activation: the wait for a late previous-round certificate
  // before this round's batch names its parents (see _produceBatch).
  let _parentWaitTimer = null;
  let _parentWaitRound = 0;                         // round whose wait ran out (or 0)
  // A member whose certificate did not come within the wait is not waited
  // for again for PARENT_WAIT_BACKOFF_ROUNDS: a member that withholds its
  // certificates (or is too far behind) cannot slow every round.
  const PARENT_WAIT_BACKOFF_ROUNDS = 10;
  const _noParentWaitUntil = new Map();             // author → first round it is waited for again
  // Outside the committee the pause doubles with each miss, and each certificate that is there in time
  // takes one miss back: those that always stay away soon hardly slow the rounds, and one that is late
  // now and then keeps its place. No such node can cost a round more than OUTSIDER_WAIT_MS.
  const OUTSIDER_MISSES_MAX = 6;
  const _outsiderMisses = new Map();                // author → { until: first round it is waited for again, misses }
  // A node outside the committee is waited for as well (its records, and its way into the committee,
  // are in its certificates), but only this long, so that no such node can hold a round up for more.
  const OUTSIDER_WAIT_MS = 500;
  const _outsiderBatchRound = new Map();            // author outside the committee → last round this node signed its batch
  let _parentWaitSince = 0, _parentWaitLimit = 0;
  // From R_b leaving a round drops this node's unsealed batch for good, so a member one round
  // trip from the quorum would never certify; it waits for its own acks (PARENT_WAIT_MS at most).
  let _ownCertWaitTimer = null;
  let _noOwnCertWaitUntil = 0;                      // first round the wait applies again
  let _ownCertWaitRound = 0;
  // Certificates are immutable by hash: their round and author, and a
  // parent-rule verdict reached with every parent stored, never change.
  // Bounded caches so the parent checks do not re-read whole certificates.
  const CERT_CACHE_CAP = 8192;
  const _certMetaCache = new Map();                 // hash → { round, author_node_id }
  const _parentRuleOkCache = new Set();             // hashes that passed the parent rule with every parent stored

  // #64: per-peer rate limiter for the late-batch ack WARN log. During
  // warm-up (quorum=1, no peers) every round advances faster than gossip
  // RTT, so every batch arrives "late" and the WARN floods one-per-round
  // per peer. We keep the metric per-batch but log only at first sighting
  // and every LATE_BATCH_LOG_INTERVAL_ROUNDS rounds thereafter, with a
  // running count of suppressed warns.
  const _lateBatchAckTracker = new Map();           // authorId → { count, lastLoggedRound }

  // Consensus counters — read by stats() for /v1/stats and periodic summary.
  // These are cumulative for the lifetime of the process; a supervisor can
  // compute deltas across snapshots for rate/throughput.
  const _metrics = {
    batches_created: 0,
    batches_received: 0,
    acks_received: 0,
    certs_created: 0,
    certs_received: 0,
    certs_parked: 0,
    certs_unblocked: 0,
    rounds_advanced: 0,
    fast_forwards: 0,
    retries: 0,
    equivocation_refused: 0,  // §1: count of refused double-attestations
    // #64: late-batch handling. Counts batches arriving after our round
    // has advanced past their batch.round but still within the bounded
    // look-back window (VOTES_RETENTION_ROUNDS). Pre-fix these were
    // silently dropped — losing peer txs whenever local round outran
    // gossip delivery by ≥1 round. Post-fix they're ack'd normally.
    acks_sent_direct: 0,
    acks_sent_fallback: 0,
    batches_acked_late: 0,
    // #64: batches arriving from beyond the look-back horizon. These
    // ARE refused — equivocation defense table is pruned beyond the
    // horizon, so we can't safely ack. Sustained ticks mean either a
    // misbehaving peer is replaying very old batches or the horizon
    // is undersized for the deployment's jitter profile.
    batches_rejected_too_old: 0,
    // #64: count of rounds where _myBatch was discarded uncertified at
    // round advance. The txs are requeued to mempool by _resetRoundState
    // and re-attempted at the next round, so this is delay-not-loss —
    // but a sustained tick means this node is consistently failing to
    // get quorum on its own batches (lagging, partitioned, or under-
    // weighted in committee).
    my_batches_orphaned: 0,
    batch_cuts_failed: 0,

    // Every round where our own batch failed to certify, empty or not.
    // my_batches_orphaned deliberately ignores empty batches, which makes a
    // registered non-committee node's only failure mode invisible: it carries
    // no user traffic, so its batches are always empty, and failing to certify
    // them is exactly what keeps it out of the committee.
    my_batches_uncertified: 0,
    my_batches_superseded: 0,
    // Own batches sent again after a restart (stored for that, from the activation).
    own_batches_resent: 0,
    // Own batches that waited for a late previous-round certificate.
    batches_waiting_late_parent: 0,
    parent_fetches: 0,       // requests to a batch's author for parents gossip had not brought
    messages_unreadable: 0,  // batches and certificates refused before they were decoded (too many fields)
    writes_refused: 0,       // votes and own batches the database refused again (busy)
    // Rounds this node stayed in for its own batch's acks after the peers' quorum, and waits that ran out.
    rounds_held_for_own_cert: 0,
    own_cert_waits_expired: 0,
    fast_forwards_held_for_own_cert: 0,
    // Own batches held because fewer than a quorum of previous-round
    // committee parents were stored (from the deterministic-commit activation
    // the batch names its parents, so it waits for them, not the seal).
    seals_waiting_parents: 0,
    // Peer batches whose parent set this node would not sign (from the
    // activation): a parent of the wrong round, twice, two of one author,
    // short of a quorum, or more parents than nodes.
    batches_rejected_parents: 0,
    // Peer batches not signed because their time is missing or too far ahead of this node's clock.
    batches_rejected_time: 0,
    // Peer batches held until every parent they name is stored, released,
    // and dropped (too far ahead, or the bounded hold is full).
    batches_parked_parents: 0,
    batches_unparked: 0,
    batches_parked_dropped: 0,
    // Peer certificates refused for fewer than a quorum of previous-round
    // committee parents (from the deterministic-commit activation).
    certs_rejected_parents: 0,
    // Own uncommitted certificates found again at start (restart recovery).
    sealed_rehydrated: 0,

    // Rounds where we did seal our own certificate. With rounds_advanced this
    // gives the seal rate, the single number that says whether a registered
    // node can earn its way into the committee.
    own_certs_sealed: 0,

    // Sealed-but-never-committed recovery. sealed_txs_requeued: txs put back
    // in the mempool because no committed anchor reached their certificate.
    // sealed_requeue_budget_spent: txs left alone after the requeue budget.
    // sealed_requeue_before_activation: due txs NOT requeued because the
    // activation has not come yet. A rising requeue count means this node's
    // certificates often land too late for peers to link them.
    sealed_txs_requeued: 0,
    own_batch_txs_restored: 0,   // txs of an uncertified own batch put back at start
    sealed_requeue_budget_spent: 0,
    // From the binding round: own certificates no other member's recent
    // certificate reaches (no anchor orders them unless a late certificate
    // still names them), their txs put back at once, and txs left alone after
    // UNREACHABLE_REQUEUE_MAX_ATTEMPTS such requeues.
    sealed_certs_unreachable: 0,
    sealed_unreachable_txs_requeued: 0,
    sealed_unreachable_budget_spent: 0,
    sealed_requeue_before_activation: 0,
  };

  // Per-peer certificate arrival delay: how long after a certificate's own BFT
  // timestamp it reached us. Exported as sum + count so the average over any
  // window is rate(sum)/rate(count). A delay approaching the round time means
  // that peer's certificates land too late to be used as parents.
  const _arrivalDelay = new Map();   // author_node_id -> { sumMs, count }

  function _recordArrivalDelay(cert) {
    const ts = Number(cert && cert.timestamp);
    if (!Number.isFinite(ts) || ts <= 0) return;
    const author = String((cert && cert.author_node_id) || "");
    if (!author || author === nodeId) return;
    const delta = nowMs() - ts;
    if (delta < 0 || delta > 600_000) return;   // clock skew or a replayed cert
    const e = _arrivalDelay.get(author) || { sumMs: 0, count: 0 };
    e.sumMs += delta;
    e.count += 1;
    _arrivalDelay.set(author, e);
  }

  // Wall-clock timestamp of the last successful round advance. Used by
  // the consensus-halt gate: if no rounds advance within the stuck-
  // threshold window (N × ROUND_TIMEOUT_MS) while we're supposed to be
  // running, the network is sub-quorum — writes get 503'd and /health
  // reports degraded status. Initialised to start() time so we don't
  // false-positive during the grace period before the first round lands.
  let _lastRoundAdvanceAt = 0;

  // Committee is derived deterministically from the DAG via getCommittee(),
  // not tracked locally. Every node reading the same DAG sees the same
  // committee, eliminating the handshake-history divergence class of bugs.

  const nodeId = config.nodeRegisteredId || config.nodeId;
  const privateKey = config.nodePrivateKey;

  // ── Lifecycle ────────────────────────────────────────────────────────────

  /**
   * Start the Narwhal consensus layer. Begins continuous round production
   * unless join state is "syncing" (in which case the first round will be
   * kicked off by exitSyncMode()).
   */
  function start() {
    if (_running) return;
    _running = true;
    // Grace period for the halt detector — without this, a freshly-booted
    // node would report "halted" for the first few seconds before any
    // round completes.
    _lastRoundAdvanceAt = nowMs();
    // From the deterministic-commit activation a (re)started node joins no
    // later than the round it can seal in (a whole-cluster restart).
    _currentRound = _joinRound(_currentRound);

    log.notice(`Narwhal started at round ${_currentRound} (committee: ${_getCommittee().length}, registered: ${getNodeCount()}, quorum: ${_getQuorum()})`);
    if (typeof mempool.keepStored === "function") mempool.keepStored(() => (_replayOut ? _heldIds([_replayOut.entry]) : null));
    _attempt("read the records to put back", _restoreReplay);
    // One that waits here was accepted after any refusal, or is judged again. One to put back may have been refused since.
    _attempt("take away refusals of waiting records", () => {
      const back = _heldIds(_replayEntries());
      _clearOldRefusals([[mempool.getAll().filter((t) => !back.has(t.tx_id)), Number.MAX_SAFE_INTEGER]]);
    });
    _restoreOwnBatchTxs();
    _attempt("hold the records to put back", () => {
      if (typeof dag.getConsensusMeta === "function" && dag.getConsensusMeta(REPLAY_DUE_META_KEY) === "1") _holdForReplay();
    });
    _rehydrateSealedAwaiting();
    // Left on disk by a stop between their commit or refusal and forget(): not to be sealed again. A refusal counts
    // only for one that waited to be put back. Any other may have been accepted here after it: it is judged again.
    _attempt("take settled records out of the mempool", () => {
      const back = _heldIds(_replayEntries());
      mempool.remove(mempool.getAll().map((t) => t.tx_id).filter((id) => (back.has(id) ? _txSettled(id) : !!dag.getTx(id))));
    });
    if (_unstored.length > 0) _storeAgain();

    if (_joinState === "ready") _scheduleNextRound(0);
  }

  /**
   * Stop the Narwhal consensus layer.
   */
  function stop() {
    _running = false;
    _clearAllTimers();
    clearTimeout(_unstoredTimer);
    clearTimeout(_fetchTimer);
    _unstoredTimer = _fetchTimer = null;
    log.notice("Narwhal stopped");
  }

  /**
   * Get current round number.
   */
  function currentRound() {
    return _currentRound;
  }

  function _clearAllTimers() {
    if (_roundTimer) { clearTimeout(_roundTimer); _roundTimer = null; }
    if (_retryTimer) { clearTimeout(_retryTimer); _retryTimer = null; }
    if (_nextRoundTimer) { clearTimeout(_nextRoundTimer); _nextRoundTimer = null; }
    if (_parentWaitTimer) { clearTimeout(_parentWaitTimer); _parentWaitTimer = null; }
    if (_ownCertWaitTimer) { clearTimeout(_ownCertWaitTimer); _ownCertWaitTimer = null; }
    if (_watchdogTimer) { clearInterval(_watchdogTimer); _watchdogTimer = null; }
  }

  /**
   * Schedule the next _beginRound() call. Replaces any currently pending
   * next-round timer. Called from start, _tryAdvanceRound, and exitSyncMode.
   */
  function _scheduleNextRound(delayMs) {
    if (!_running) return;
    if (_nextRoundTimer) { clearTimeout(_nextRoundTimer); _nextRoundTimer = null; }
    _nextRoundTimer = setTimeout(() => {
      _nextRoundTimer = null;
      _beginRound();
    }, delayMs);
  }

  // ── Round lifecycle ──────────────────────────────────────────────────────

  // Byzantine-fork halt: anti-entropy detected persistent same-round
  // state_merkle_root divergence with ≥1 peer. Stay halted until operator
  // clears the flag manually (after forensic investigation + manual rejoin).
  // Auto-resolution would silently mask a real safety-violation event.
  let _byzantineForkHalt = null;  // { reason, atRound, peerNodeId, since }

  function haltDueToByzantineFork({ reason, atRound, peerNodeId } = {}) {
    if (_byzantineForkHalt) return; // already halted; first signal wins
    _byzantineForkHalt = {
      reason: reason || "unspecified byzantine-fork divergence",
      atRound: atRound != null ? atRound : _currentRound,
      peerNodeId: peerNodeId || "unknown",
      since: nowMs(),
    };
    log.error(`HALT (byzantine_fork): ${_byzantineForkHalt.reason}`);
  }

  function clearByzantineForkHalt() {
    if (!_byzantineForkHalt) return;
    log.notice(`Cleared byzantine_fork halt (was: ${_byzantineForkHalt.reason})`);
    _byzantineForkHalt = null;
  }

  function _canProduce() {
    return _running && _joinState === "ready" && !_byzantineForkHalt;
  }

  // Whatever fails in a step, the round goes on: a timer follows it and tries
  // again. False when it failed.
  function _attempt(what, step) {
    try { step(); return true; } catch (err) { log.error(`Round ${_currentRound}: could not ${what}: ${err.message}`); return false; }
  }

  function _tryProduceBatch() { return _attempt("produce a batch", _produceBatch); }

  /**
   * What the round and retry timers do: a batch where this round has none (one
   * held back for a parent quorum, or one that failed), then seal and advance.
   * True while the round still needs a timer.
   */
  function _driveRound() {
    // Not when this round is about to begin: before the activation beginning it cuts another batch.
    if (!_nextRoundTimer || parentsBoundAt(_currentRound)) _tryProduceBatch();
    _attempt("acknowledge its batch", _ackOwnBatch);
    _attempt("seal its batch", _tryCreateCertificate);
    let short = true;
    _attempt("advance", () => { _tryAdvanceRound(); short = _roundQuorumCount() < _getQuorum(); });
    return short;
  }

  function _beginRound() {
    if (!_canProduce()) return;

    _resetRoundState();

    // Try certificate immediately (works in single-node mode where quorum=1)
    // In single-node, this will create cert + advance round synchronously.
    const roundBeforeTry = _currentRound;
    _tryProduceBatch();

    // Only set the timeout if the round hasn't already advanced.
    // In single-node, _tryCreateCertificate → _tryAdvanceRound fires synchronously,
    // so _currentRound is already incremented. Setting a timer here would fire on
    // stale state and cause spurious round advances.
    if (_currentRound === roundBeforeTry) {
      _roundTimer = setTimeout(() => {
        _roundTimer = null;
        if (!_running) return;

        // If still stuck, enter the retry loop.
        if (_driveRound() && _running) {
          _retryCount++;
          _scheduleRetry();
        }
      }, CONSENSUS.ROUND_TIMEOUT_MS);
    }
  }

  /**
   * The parents a batch of round r names from the activation: every stored
   * certificate of r - 1 that passes the parent-quorum rule, one per author
   * (an author with two stored certificates for r - 1, possible only before
   * the activation, is named once). Null while they hold no quorum of
   * distinct r - 1 committee authors (#370): the batch waits, because its
   * certificate could never be accepted and its acks would bind it for good.
   */
  function _batchParents(r) {
    if (r <= 1) return [];
    const byAuthor = new Map();
    for (const p of dag.getCertificatesByRound(r - 1)) {
      if (byAuthor.has(p.author_node_id)) continue;
      // A certificate that fails the parent-quorum rule (stored through a
      // pull before its parents were) is never referenced: peers refuse it,
      // so a certificate naming it would never be stored by them.
      if (!_passesParentRule(p)) continue;
      byAuthor.set(p.author_node_id, p);
    }
    const parentCommittee = new Set(_getCommittee(r - 1));
    let backers = 0;
    for (const a of byAuthor.keys()) if (parentCommittee.has(a)) backers++;
    if (backers < quorumSize(parentCommittee.size)) return null;
    return [...byAuthor.values()];
  }

  function _cacheAdd(mapOrSet, key, value) {
    if (mapOrSet.size >= CERT_CACHE_CAP) mapOrSet.delete(mapOrSet.keys().next().value);
    if (mapOrSet instanceof Map) mapOrSet.set(key, value); else mapOrSet.add(key);
  }

  /** Round and author of a stored certificate, or null. */
  function _certMeta(hash) {
    const hit = _certMetaCache.get(hash);
    if (hit) return hit;
    let c = null;
    try { c = dag.getCertificate(hash); } catch { c = null; }
    if (!c) return null;
    const meta = { round: c.round, author_node_id: c.author_node_id, parent_hashes: c.parent_hashes || [] };
    _cacheAdd(_certMetaCache, hash, meta);
    return meta;
  }

  /** parentQuorumRefusal(p) === null, remembered once every parent of p is stored. */
  function _passesParentRule(p) {
    if (_parentRuleOkCache.has(p.hash)) return true;
    const ok = parentQuorumRefusal(p, { getCertificate: (h) => _certMeta(h), committeeAt: _getCommittee }) === null;
    if (ok && (p.parent_hashes || []).every(h => _certMeta(h))) _cacheAdd(_parentRuleOkCache, p.hash);
    return ok;
  }

  /**
   * Phase 1: cut this round's batch from the mempool and broadcast it. From
   * the activation the batch names its parents (they are fixed here, and the
   * acks sign them); without a parent quorum it is not made yet and the round
   * timer, the retry loop and each arriving parent try again. Returns true
   * when a batch was made.
   */
  function _produceBatch() {
    if (!_canProduce() || _myBatch) return false;

    let parentHashes;
    if (parentsBoundAt(_currentRound)) {
      // A batch this node already signed for this round (before a restart) is
      // sent again as it was: peers that acked or hold it refuse any other
      // batch for (round, this node), and with the parents in the hash a
      // fresh batch would almost never match.
      const kept = _keptOwnBatch(_currentRound);
      // Its txs went back to the mempool at start; they leave in this batch.
      if (kept) {
        const ids = (kept.txs || []).map(t => t.tx_id);
        // Off the disk only once the batch itself is there (_keepOwnBatch).
        if (_unstored.some((e) => e.batch === kept)) mempool.takeOut(ids); else mempool.remove(ids);
        return _sendOwnBatch(kept, true);
      }
      const parents = _batchParents(_currentRound);
      if (!parents) {
        _metrics.seals_waiting_parents++;
        return false;
      }
      // Wait a little for a committee member still producing whose previous
      // round certificate is not here yet: a parent set fixed without it
      // would leave its certificate out for good. Each such certificate that
      // arrives re-runs this; the wait runs out after PARENT_WAIT_MS.
      // A round that has its quorum already is decided without it: no wait.
      if (_parentWaitRound !== _currentRound && _roundQuorumCount() < _getQuorum() && _waitForLateParents(parents)) return false;
      for (const c of parents) {
        const m = _outsiderMisses.get(c.author_node_id);
        if (m && m.misses > 0) m.misses--;
      }
      parentHashes = parents.map(c => c.hash);
    }

    // Phase 1: Create batch from mempool and broadcast. Rotation txs ride
    // normal batches: production never pauses ahead of a rotation's
    // activation (time-targeted, round-executed model), so the old
    // pause/carve-out deadlocks cannot form.
    // Soft cap under the genesis validity limit: a round's commit applies in
    // one synchronous event-loop task, so batch size bounds the stall.
    // The batch is signed and stored while its txs are still in the stored
    // mempool, and drain() takes them off the disk after that: until a
    // certificate holds them this is their only stored copy, and a process can
    // die at any point in between. From the activation the batch itself is
    // stored, before it leaves (as votes_seen is before an ack), so a restart in
    // this round sends the same one. Before it only the txs are stored.
    const cut = (txs) => {
      batch = createBatch(_currentRound, nodeId, txs, privateKey, parentHashes);
      if (parentHashes) return _keepOwnBatch(batch);
      if (txs.length > 0) _keepOwnBatch({ round: _currentRound, txs });
      return true;
    };
    // Txs no batch could be cut from stay in the mempool, and the round goes on
    // with an empty batch.
    let batch = null;
    try {
      mempool.drain(Math.min(CONSENSUS.MAX_TXS_PER_CERTIFICATE || BATCH_TX_SOFT_CAP, BATCH_TX_SOFT_CAP), cut,
        recordsBoundAtRound(_currentRound) ? recordProblem : undefined);
    } catch (err) {
      // A batch that was already stored is this round's batch, and stays it.
      _metrics.batch_cuts_failed++;
      log.error(`Round ${_currentRound}: no batch could be made from the mempool's records: ${err.message}`);
    }
    if (!batch) cut([]);
    return _sendOwnBatch(batch, false);
  }

  /**
   * Other committee members of r - 1 with no stored r - 1 certificate that
   * are still producing: their r - 2 certificate is stored, or this node signed
   * their r - 1 batch (a member that rejoined behind the quorum has no recent
   * certificate yet). A member that crashed or was cut off has neither.
   */
  function _lateParentAuthors(r, parents, outsiders = false) {
    if (r <= 2 || !(CONSENSUS.PARENT_WAIT_MS > 0)) return [];
    const have = new Set(parents.map(c => c.author_node_id));
    const late = [];
    if (outsiders) {
      const committee = new Set(_getCommittee(r - 1));
      for (const [m, last] of _outsiderBatchRound) {
        if (last === r - 1 && !have.has(m) && !committee.has(m) && !(_outsiderMisses.get(m)?.until > r)) late.push(m);
      }
      return late;
    }
    for (const m of _getCommittee(r - 1)) {
      // Never itself: its own r - 1 certificate missing means it never sealed one.
      if (have.has(m) || m === nodeId) continue;
      if ((_noParentWaitUntil.get(m) || 0) > r) continue;
      let live = null;
      try { live = dag.getCertificateByAuthorRound(m, r - 2) || dag.getSeenVote(r - 1, m); } catch { live = null; }
      if (live) late.push(m);
    }
    return late;
  }

  /** Whether this round's batch waits for a late parent now. The limit counts from the round's first wait. */
  function _waitForLateParents(parents) {
    const limit = _lateParentAuthors(_currentRound, parents).length > 0 ? CONSENSUS.PARENT_WAIT_MS
      : _lateParentAuthors(_currentRound, parents, true).length > 0 ? Math.min(OUTSIDER_WAIT_MS, CONSENSUS.PARENT_WAIT_MS) : 0;
    if (limit === 0) return false;
    if (_parentWaitTimer && _parentWaitLimit === limit) return true;
    const waited = _parentWaitTimer ? performance.now() - _parentWaitSince : 0;
    if (!_parentWaitTimer) {
      _parentWaitSince = performance.now();
      _metrics.batches_waiting_late_parent++;
    }
    clearTimeout(_parentWaitTimer);
    _parentWaitTimer = null;
    if (waited >= limit) return false;
    _parentWaitLimit = limit;
    _armParentWait(limit - waited);
    return true;
  }

  function _armParentWait(ms) {
    const round = _currentRound;
    _parentWaitTimer = setTimeout(() => {
      _parentWaitTimer = null;
      if (!_running || _currentRound !== round) return;
      _parentWaitRound = round;
      _attempt("note the late parents", () => {
        const parents = _batchParents(round);
        if (!parents) return;
        const late = _lateParentAuthors(round, parents);
        for (const m of _lateParentAuthors(round, parents, true)) {
          const misses = Math.min((_outsiderMisses.get(m)?.misses || 0) + 1, OUTSIDER_MISSES_MAX);
          _outsiderMisses.set(m, { until: round + PARENT_WAIT_BACKOFF_ROUNDS * 2 ** (misses - 1), misses });
        }
        for (const m of late) _noParentWaitUntil.set(m, round + PARENT_WAIT_BACKOFF_ROUNDS);
        if (_noParentWaitUntil.size > 4 * Math.max(1, _getCommittee().length)) {
          for (const [m, until] of _noParentWaitUntil) if (until <= round) _noParentWaitUntil.delete(m);
        }
      });
      _tryProduceBatch();
    }, ms);
  }

  function _holdForOwnCertificate() {
    if (!parentsBoundAt(_currentRound) || !(CONSENSUS.PARENT_WAIT_MS > 0)) return false;
    if (_myCertificateCreated || !_myBatch || _myBatch.round !== _currentRound) return false;
    if (_noOwnCertWaitUntil > _currentRound) return false;
    if (_ownCertWaitTimer) return true;
    const round = _currentRound;
    _ownCertWaitRound = round;
    _metrics.rounds_held_for_own_cert++;
    _ownCertWaitTimer = setTimeout(() => {
      _ownCertWaitTimer = null;
      if (!_running || _currentRound !== round) return;
      if (!_myCertificateCreated) {
        // Acks that never came back (cut off, or refused): do not slow the next rounds too.
        _metrics.own_cert_waits_expired++;
        _noOwnCertWaitUntil = round + PARENT_WAIT_BACKOFF_ROUNDS;
      }
      if (!_attempt("advance", _tryAdvanceRound)) _scheduleRetry();
    }, CONSENSUS.PARENT_WAIT_MS);
    return true;
  }

  const OWN_BATCH_META_KEY = "narwhal_own_batch";
  const _unstoredVotes = new Map();                 // "round|author" → a vote the database refused (busy)
  // From the activation: writes the database refused and what waits for them, in order. Nothing is said
  // before it is stored, so they are tried again every UNSTORED_RETRY_MS until the database takes them.
  const UNSTORED_RETRY_MS = 200;
  const _unstored = [];
  let _unstoredTimer = null;

  function _storeInTurn(entry) {
    _unstored.push(entry);
    if (!_unstoredTimer) _unstoredTimer = setTimeout(_storeAgain, UNSTORED_RETRY_MS);
  }

  function _storeAgain() {
    _unstoredTimer = null;
    if (!_running) return;
    while (_unstored.length > 0) {
      const { write, step } = _unstored[0];
      if (write) {
        try { write(); } catch {
          _metrics.writes_refused++;
          _unstoredTimer = setTimeout(_storeAgain, UNSTORED_RETRY_MS);
          return;
        }
      }
      _unstored.shift();
      if (step) dag.whenStored(() => { if (_running) _attempt("go on after a stored write", step); });
    }
  }
  // Round of the stored own batch (undefined: not known), so a batch attempt for
  // another round skips reading back and parsing up to 2 MB.
  let _keptRound;
  let _signedBatch = null;                          // the last own batch that names its parents, stored or not

  function _keepOwnBatch(batch) {
    const bound = Array.isArray(batch.parent_hashes);
    if (bound) _signedBatch = batch;
    // Tried again later: not over a newer batch, which may be stored and sent by then.
    const write = () => {
      if ((bound && _signedBatch !== batch) || typeof dag.setConsensusMeta !== "function") return;
      dag.setConsensusMeta(OWN_BATCH_META_KEY, JSON.stringify(batch), bound);
      _keptRound = batch.round;
    };
    try { write(); return true; } catch (err) {
      _keptRound = undefined;
      log.warn(`Round ${batch.round}: could not store own batch: ${err.message}`);
      // Its txs stay in the stored mempool until it is stored.
      if (bound) _storeInTurn({ write, batch, step: () => {
        const replay = _heldIds(_replayEntries());  // put back meanwhile: they stay
        if (_signedBatch === batch) mempool.forget((batch.txs || []).map((t) => t.tx_id).filter((id) => !replay.has(id)));
      } });
      return false;
    }
  }

  /**
   * At start: txs of the last own batch that no own certificate holds go back
   * to the front of the mempool. Settled txs (committed or rejected) stay out,
   * and a sealed batch is left to the sealed recovery. From the activation a
   * node back in the batch's round sends that batch again (_produceBatch).
   */
  function _restoreOwnBatchTxs() {
    let kept = null;
    try {
      const raw = typeof dag.getConsensusMeta === "function" ? dag.getConsensusMeta(OWN_BATCH_META_KEY) : null;
      kept = raw ? JSON.parse(raw) : null;
      _keptRound = kept && Number.isSafeInteger(kept.round) ? kept.round : null;
    } catch (err) {
      log.warn(`Own batch could not be read at start: ${err.message}`);
      return;
    }
    if (!kept || !Array.isArray(kept.txs)) return;
    const own = typeof dag.getCertificateByAuthorRound === "function" ? dag.getCertificateByAuthorRound(nodeId, kept.round) : null;
    const sealed = new Set(((own && own.batch && own.batch.txs) || []).map(t => t.tx_id));
    _clearOldRefusals([[kept.txs, kept.created_at]]);
    const open = kept.txs.filter(t => t && t.tx_id && !sealed.has(t.tx_id) && !_txSettled(t.tx_id));
    const restored = _requeueTxs(open);
    _metrics.own_batch_txs_restored += restored;
    if (restored > 0) log.info(`Restored ${restored} txs of the uncertified batch of round ${kept.round} to the mempool`);
  }

  /** This node's stored batch for round r (a check of hash and signature included), or null. */
  function _keptOwnBatch(r) {
    // A database that refused the write (busy with a snapshot) must not lead to a second batch.
    if (_signedBatch && _signedBatch.round === r) return _signedBatch;
    if (_keptRound !== undefined && _keptRound !== r) return null;
    let raw = null;
    try { raw = typeof dag.getConsensusMeta === "function" ? dag.getConsensusMeta(OWN_BATCH_META_KEY) : null; } catch { return null; }
    if (!raw) { _keptRound = null; return null; }
    let b = null;
    try { b = JSON.parse(raw); } catch { return null; }
    _keptRound = b && Number.isSafeInteger(b.round) ? b.round : null;
    if (!b || b.round !== r || b.author_node_id !== nodeId || !Array.isArray(b.parent_hashes)) return null;
    const key = getNodeKey(nodeId);
    if (!key || !verifyBatch(b, key).valid) return null;
    return b;
  }

  function _sendOwnBatch(batch, resent) {
    const txs = batch.txs || [];
    _myBatch = batch;
    _peerBatches.set(nodeId, _myBatch);
    if (resent) {
      _metrics.own_batches_resent++;
      log.info(`Round ${_currentRound}: sending again the batch signed before a restart (${txs.length} txs)`);
    }

    // Broadcast batch on MEMPOOL topic (separate from certificates)
    _onceStored(batch.round, () => {
      if (_neverStored(batch)) return;
      try {
        const batchBuf = encode("Batch", serializeBatch(batch));
        network.publish(network.TOPICS.MEMPOOL, batchBuf);
      } catch (err) {
        log.error(`Round ${batch.round}: failed to broadcast batch: ${err.message}`);
      }
    });

    if (txs.length > 0) {
      // Only this branch is operator-relevant (real txs hit a round).
      log.info(`Round ${_currentRound}: batch created with ${txs.length} txs`);
    } else {
      log.debug(`Round ${_currentRound}: empty batch (vote round)`);
    }
    _metrics.batches_created++;

    _ackOwnBatch();
    _tryCreateCertificate();
    return true;
  }

  // Self-ack our own batch. signed_at is bound into the ack signature
  // (BFT Time) — every ack from every node carries the acker's wall-clock
  // at sign time. The cert author later derives cert.timestamp as the
  // median of all 2f+1 signed_at values.
  function _ackOwnBatch() {
    if (!_myBatch || (_batchAcks.get(_myBatch.hash) || []).some(a => a.acker_node_id === nodeId)) return;
    _recordAck(_myBatch.hash, createBatchAck(_myBatch.hash, nodeId, nowMs(), privateKey));
  }

  /**
   * Periodic retry when the round is stuck below quorum.
   *
   * GossipSub is best-effort — on each retry, re-broadcast whatever we already
   * have so peers that missed the original publish can still collect it.
   * Receivers dedup on message hash, so re-publishing is a no-op for peers
   * that already have it.
   */
  function _scheduleRetry() {
    if (_retryTimer || !_running) return;
    _retryTimer = setTimeout(() => {
      _retryTimer = null;
      if (!_running) return;

      _metrics.retries++;
      _retryCount++;

      // #48: request cached acks from missing peers; falls back to batch rebroadcast
      _requestMissingAcks().catch(err => log.debug(`_requestMissingAcks: ${err.message}`));
      _rebroadcastOwnCertificate();

      // Sync paths (AE cert-fill, post-snapshot cert-fill) write certs
      // directly to the DAG via dag.saveCertificate without going through
      // handleIncomingCertificate, so _roundCertificates never gets updated
      // by those paths. Reconcile here on every retry tick so a cert that
      // arrived via sync within the last ROUND_TIMEOUT_MS is picked up
      // before _tryAdvanceRound checks quorum.
      try {
        const dagCerts = dag.getCertificatesByRound(_currentRound);
        for (const cert of dagCerts) {
          if (!_roundCertificates.has(cert.author_node_id)) {
            _roundCertificates.set(cert.author_node_id, cert);
          }
        }
      } catch (err) {
        log.debug(`Round ${_currentRound}: DAG cert reconcile failed: ${err.message}`);
      }

      // Keep retrying if still stuck
      if (_driveRound() && _running) _scheduleRetry();
    }, CONSENSUS.ROUND_TIMEOUT_MS);
  }

  /**
   * From the activation, runs step once the batch or vote just written is on disk: what a node has
   * said and then forgets in a crash, it may say differently after the restart.
   */
  function _onceStored(round, step) {
    if (!parentsBoundAt(round) || typeof dag.whenStored !== "function") return step();
    if (_unstored.length > 0) return _storeInTurn({ step });
    dag.whenStored(() => { if (_running) step(); });
  }

  /** A newer batch of this node took this one's place: it may have waited for a database that never stored it. */
  function _neverStored(batch) {
    return Array.isArray(batch.parent_hashes) && !!_signedBatch && _signedBatch.round > batch.round;
  }

  function _rebroadcastOwnBatch() {
    if (!_myBatch) return;
    try {
      const buf = encode("Batch", serializeBatch(_myBatch));
      const batch = _myBatch;
      _onceStored(batch.round, () => { if (!_neverStored(batch)) network.publish(network.TOPICS.MEMPOOL, buf); });
      log.debug(`Round ${_currentRound}: re-broadcast own batch`);
    } catch (err) {
      log.warn(`Round ${_currentRound}: batch re-broadcast failed: ${err.message}`);
    }
  }

  // Ask each missing-acker peer for their cached ack via the lightweight
  // ack-request protocol (#48). Falls back to full batch rebroadcast for any
  // peer that doesn't have a cached ack (they never received the original batch).
  async function _requestMissingAcks() {
    if (!_myBatch || typeof network.sendAckRequest !== "function") {
      _rebroadcastOwnBatch();
      return;
    }
    const batchHashHex = _myBatch.hash;
    const committee = _getCommittee(_currentRound);
    const ackedSet = new Set((_batchAcks.get(batchHashHex) || []).map(a => a.acker_node_id));
    const missing = committee.filter(id => id !== nodeId && !ackedSet.has(id));
    if (missing.length === 0) return;

    let needsFallback = false;
    await Promise.all(missing.map(async (ackerNodeId) => {
      const ackBuf = await network.sendAckRequest(batchHashHex, ackerNodeId);
      if (ackBuf) {
        try { handleIncomingAck(ackBuf); }
        catch (err) { log.debug(`Failed to handle cached ack from ${ackerNodeId.slice(-8)}: ${err.message}`); }
      } else {
        needsFallback = true;
      }
    }));
    if (needsFallback) _rebroadcastOwnBatch();
  }

  function _rebroadcastOwnCertificate() {
    if (!_myCertificateCreated) return;
    const cert = _roundCertificates.get(nodeId);
    if (!cert) return;
    try {
      const buf = encode("Certificate", serializeCertificate(cert));
      if (buf.length <= CONSENSUS.CERTIFICATE_MAX_BYTES) {
        network.publish(network.TOPICS.CERTIFICATES, buf);
        log.debug(`Round ${_currentRound}: re-broadcast own certificate`);
      }
    } catch (err) {
      log.warn(`Round ${_currentRound}: cert re-broadcast failed: ${err.message}`);
    }
  }

  // Re-insert in reverse so the batch's first tx ends up at the mempool head.
  function _requeueTxs(txs) {
    let requeued = 0;
    const held = _heldIds();
    for (let k = txs.length - 1; k >= 0; k--) {
      if (held.has(txs[k].tx_id)) continue;         // it keeps its turn
      _attempt("put a record back in the mempool", () => { if (mempool.addFront(txs[k], nowMs(), { accepted: true })?.added) requeued++; });
    }
    return requeued;
  }

  function _resetRoundState() {
    // #64: if our own batch never formed a cert at this round, return
    // its txs to the FRONT of the mempool so they get re-batched at
    // the next round, drained ahead of newer arrivals (the orphaned
    // txs were submitted earlier and deserve their original FIFO
    // position). Without this, txs we drained at T+0 but never got
    // 2f+1 acks for are silently lost when the round advances.
    //
    // The fast-forward path at handleIncomingBatch already requeues;
    // duplicating the logic here so it ALSO fires on natural advance
    // (via _tryAdvanceRound seeing 2f+1 certs from peers, even when
    // those certs don't include our own batch).
    if (_myBatch && !_myCertificateCreated) {
      const orphanedTxs = _myBatch.txs || [];
      _metrics.my_batches_uncertified++;
      if (orphanedTxs.length > 0) {
        const requeued = _requeueTxs(orphanedTxs);
        _metrics.my_batches_orphaned++;
        log.warn(`Round ${_myBatch.round} advanced without certifying my own batch — front-requeued ${requeued}/${orphanedTxs.length} txs to mempool`);
      }
      // Empty batches at vote rounds advancing without cert is normal
      // (peer certs arrive faster than ack quorum on our self-emitted
      // empty batch). Don't bump my_batches_orphaned for them — would
      // drown the signal we actually care about (orphaned tx-bearing
      // batches).
    }
    _myBatch = null;
    _peerBatches.clear();
    _batchAcks.clear();
    _roundCertificates.clear();
    _myCertificateCreated = false;
    if (_parentWaitTimer) { clearTimeout(_parentWaitTimer); _parentWaitTimer = null; }
    // A round jump ends the wait; _beginRound again in the same round (a deferred cert save) does not.
    if (_ownCertWaitTimer && _ownCertWaitRound !== _currentRound) { clearTimeout(_ownCertWaitTimer); _ownCertWaitTimer = null; }
    if (_retryTimer) { clearTimeout(_retryTimer); _retryTimer = null; }
    _retryCount = 0;
    _reloadRoundCertificates();
  }

  // True when the DAG holds a quorum of distinct committee certificates at r - 1.
  function _hasParentQuorum(r) {
    if (r <= 1) return true;
    const committee = new Set(_getCommittee(r - 1));
    const authors = new Set();
    for (const c of dag.getCertificatesByRound(r - 1)) if (committee.has(c.author_node_id)) authors.add(c.author_node_id);
    return authors.size >= quorumSize(committee.size);
  }

  /**
   * From the deterministic-commit activation a node joins a later round only
   * as far as it can seal: one past the newest round whose committee holds a
   * quorum of stored certificates. Jumping further strands the round below
   * short of certificates for good, because every node then waits for parents
   * that nobody will make (seen in the local trial: all three nodes jumped to
   * the activation round and stalled). Missing certificates arrive by gossip
   * or the back-fill, and the node moves on through the normal round advance.
   * Based on PR 374 (0c489076, Tushar Bhendarkar).
   */
  function _joinRound(proposed, { fallback = proposed } = {}) {
    if (!activeAtRound(proposed)) return proposed;
    const floor = Math.max(2, proposed - CONSENSUS.VOTES_RETENTION_ROUNDS);
    for (let r = proposed; r >= floor; r--) {
      if (_hasParentQuorum(r)) return r;
    }
    return fallback;
  }

  // The round rules (#369, #378) start one round before the activation round
  // R*: a node leaves R* - 1 only on a quorum of R* - 1 committee
  // certificates, which is exactly what sealing at R* needs. Starting them at
  // R* let a fleet leave R* - 1 on leftovers or outsiders' certificates and
  // then wait at R* for parents nobody would make (seen in the simulation).
  const _roundRulesAt = (r) => activeAtRound(r + 1);

  // From then on the round's certificate set is exactly the stored
  // certificates of the current round: leftovers of the previous round are
  // dropped and certificates that landed before we reached this round count.
  function _reloadRoundCertificates() {
    if (!_roundRulesAt(_currentRound)) return;
    for (const [author, c] of _roundCertificates) {
      if (!c || c.round !== _currentRound) _roundCertificates.delete(author);
    }
    try {
      for (const c of dag.getCertificatesByRound(_currentRound)) {
        if (!_roundCertificates.has(c.author_node_id)) _roundCertificates.set(c.author_node_id, c);
      }
    } catch (err) {
      log.warn(`Round ${_currentRound}: could not load this round's certificates: ${err.message}`);
    }
  }

  // Certificates that count toward this round's quorum. From the activation
  // only this round's certificates from committee members count (#369, #378);
  // before it every entry counts, as before.
  function _roundQuorumCount() {
    if (!_roundRulesAt(_currentRound)) return _roundCertificates.size;
    const committee = new Set(_getCommittee(_currentRound));
    let counted = 0;
    for (const [author, c] of _roundCertificates) {
      if (c && c.round === _currentRound && committee.has(author)) counted++;
    }
    return counted;
  }

  // ── Batch handling ──────────────────────────────────────────────────────

  /**
   * True for a gossip message this node drops anyway, so the network does not
   * forward it: a batch past the stale horizon (as handleIncomingBatch rejects it),
   * a certificate already stored from GOSSIP_STALE_CERT_ROUNDS or more below, or
   * a message over the size limit (messageProblem), which is not decoded here.
   */
  function isStaleGossip(topic, data) {
    if (!_running) return false;
    if (topic === network.TOPICS.MEMPOOL) {
      if (messageProblem("Batch", data, _currentRound)) return true;   // the handler refuses it too
      const batch = deserializeBatch(decode("Batch", data));
      return batch.round < _currentRound - CONSENSUS.VOTES_RETENTION_ROUNDS;
    }
    if (topic === network.TOPICS.CERTIFICATES) {
      if (messageProblem("Certificate", data, _currentRound)) return true;   // the handler refuses it too
      const cert = deserializeCertificate(decode("Certificate", data));
      return cert.round <= _currentRound - GOSSIP_STALE_CERT_ROUNDS && !!dag.getCertificate(cert.hash);
    }
    return false;
  }

  /**
   * Handle an incoming batch from a peer (via MEMPOOL topic).
   */
  function handleIncomingBatch(data) {
    if (!_running) return;

    // Byzantine-fork halt is comprehensive — no production (gated in
    // _canProduce), no counter advance (gated in _tryAdvanceRound), AND
    // no acks. Without this gate, a halted node keeps signing acks for
    // peer batches; those acks land in peer certs; anchor walks count
    // the halted node's participation; rotation_participation stays
    // above the eviction threshold. Result: the halted node never gets
    // dropped at the next committee rotation. Closing this gap lets RP
    // decay naturally to zero so eviction happens on schedule.
    if (_byzantineForkHalt) {
      _metrics.batches_dropped_byzantine_halt = (_metrics.batches_dropped_byzantine_halt || 0) + 1;
      return;
    }

    // Enforce size limit (batch is part of certificate, share the limit)
    if (data && data.length > CONSENSUS.CERTIFICATE_MAX_BYTES) {
      log.warn(`Rejected oversized batch: ${data.length} bytes`);
      return;
    }

    const unreadable = messageProblem("Batch", data, _currentRound);
    if (unreadable) {
      _metrics.messages_unreadable++;
      log.warn(`Rejected incoming batch: it ${unreadable}`);
      return;
    }

    let batch;
    try {
      batch = deserializeBatch(decode("Batch", data));
    } catch (err) {
      log.warn(`Failed to decode incoming batch: ${err.message}`);
      return;
    }

    // Validate author
    const authorKey = getNodeKey(batch.author_node_id);
    if (!authorKey) {
      log.warn(`Round ${_currentRound}: rejected batch from unregistered node ${batch.author_node_id}`);
      return;
    }

    // Verify signature
    const result = verifyBatch(batch, authorKey);
    if (!result.valid) {
      log.warn(`Round ${_currentRound}: rejected invalid batch from ${batch.author_node_id}: ${result.error}`);
      return;
    }
    _certGate.noteVerifiedBatch(batch);

    // During sync — ignore batches, our round is stale and will be resynced.
    if (_joinState === "syncing") {
      log.debug(`Ignoring batch from ${batch.author_node_id} — sync in progress`);
      return;
    }

    // Round-drift recovery: if a peer is producing at a higher round, the
    // cluster has moved on without us (we advanced slower, or missed a quorum
    // window). Fast-forward to catch up — abandon any in-flight round state,
    // join the peer's round, and immediately begin our own round so we can
    // contribute a batch + ack this peer's batch too.
    //
    // #64: orphan-tx requeue is centralised in `_resetRoundState` (which
    // we call below). When _myBatch was uncertified, _resetRoundState
    // front-loads its txs back into the mempool so they drain ahead of
    // newer arrivals at the next round. Don't duplicate the requeue
    // here.
    // A peer's batch names a round, nothing more: from the activation it moves this node only to a
    // round it can seal in, never to one a batch claims (a far-future one would strand it there).
    const ffTarget = batch.round > _currentRound ? _joinRound(batch.round, { fallback: _currentRound }) : 0;
    // Waiting for its own certificate it stays in its round (the wait ends it): a far member would
    // otherwise follow the quorum's next batch every round and never certify.
    if (ffTarget > _currentRound && _ownCertWaitTimer) _metrics.fast_forwards_held_for_own_cert++;
    if (ffTarget > _currentRound && !_ownCertWaitTimer) {
      _metrics.fast_forwards++;
      log.info(`Round ${_currentRound}: peer ${batch.author_node_id} is at round ${batch.round}, fast-forwarding to ${ffTarget}`);
      _currentRound = ffTarget;
      // Following the committee is progress: a node whose own batches land late
      // fast-forwards every round and otherwise reported sub_quorum (AZ, 2026-09-30).
      _lastRoundAdvanceAt = nowMs();
      _resetRoundState();
      if (_roundTimer) { clearTimeout(_roundTimer); _roundTimer = null; }
      if (_nextRoundTimer) { clearTimeout(_nextRoundTimer); _nextRoundTimer = null; }
      // Kick off our own production at the new round, then fall through to
      // store + ack the peer batch below.
      _beginRound();
    }

    // Late-batch handling (#64). Two thresholds:
    //
    //   1. Beyond horizon (`< _currentRound - VOTES_RETENTION_ROUNDS`):
    //      refuse. The equivocation defense table (`votes_seen`) is
    //      pruned at exactly this window, so we don't have the prior-
    //      vote record to enforce "I've already attested to this
    //      (round, author)". Ack'ing here would risk double-signing
    //      under peer equivocation.
    //
    //   2. Within horizon (between `_currentRound - HORIZON` and
    //      `_currentRound`): ack normally. Reference Narwhal does this
    //      so a peer whose batch arrived a few hundred ms after we
    //      advanced doesn't have its txs orphaned. The cert can form
    //      retroactively; future Bullshark anchor walks pick it up via
    //      parent links. Sync-mode joiners are gated separately at
    //      line "_joinState === 'syncing'" above.
    //
    // Pre-fix: any `batch.round < _currentRound` was dropped silently.
    // Live impact: 2026-04-29 round 10244 — node 1's REGISTER_IDENTITY
    // batch arrived ~270ms late (one round boundary), got dropped on
    // both peers, never formed a cert, tx orphaned. User got 200 +
    // tip_id from API but GET 404'd forever.
    const horizon = CONSENSUS.VOTES_RETENTION_ROUNDS;
    if (batch.round < _currentRound - horizon || batch.round < _votesFloor) {
      log.debug(`Round ${_currentRound}: rejected batch from round ${batch.round} (beyond stale horizon ${horizon} rounds) author=${batch.author_node_id}`);
      _metrics.batches_rejected_too_old++;
      return;
    }
    if (batch.round < _currentRound) {
      _metrics.batches_acked_late++;
      // #64: rate-limit the WARN. First sighting from a peer logs immediately;
      // subsequent ones are summarised every LATE_BATCH_LOG_INTERVAL_ROUNDS
      // rounds with a running count. Otherwise warm-up (quorum=1, no peers)
      // floods the log one-per-round per peer because each round advances
      // before gossip RTT completes.
      const tracker = _lateBatchAckTracker.get(batch.author_node_id);
      if (!tracker) {
        log.warn(`Round ${_currentRound}: ack'ing late batch from round ${batch.round} (within horizon ${horizon}) author=${batch.author_node_id}`);
        _lateBatchAckTracker.set(batch.author_node_id, { count: 1, lastLoggedRound: _currentRound });
      } else {
        tracker.count++;
        if (_currentRound - tracker.lastLoggedRound >= LATE_BATCH_LOG_INTERVAL_ROUNDS) {
          log.warn(`Round ${_currentRound}: ack'ing late batch from round ${batch.round} (within horizon ${horizon}) author=${batch.author_node_id} — ${tracker.count} late batches from this peer since last log`);
          tracker.count = 0;
          tracker.lastLoggedRound = _currentRound;
        }
      }
      // fall through to equivocation guard + ack
    }

    // §1 Equivocation defense: refuse to sign a second attestation for the
    // same (round, author) with different content. Persistent across restarts
    // so a crash mid-round can't leave us attesting to two different batches.
    // Peer equivocation (same author broadcasting two batches at same round)
    // is also caught here — we endorse only the first one we saw.
    const priorVote = dag.getSeenVote(batch.round, batch.author_node_id) || _unstoredVotes.get(`${batch.round}|${batch.author_node_id}`);
    if (priorVote) {
      if (priorVote.batch_hash !== batch.hash) {
        log.error(`EQUIVOCATION detected from ${batch.author_node_id} at round ${batch.round}: ` +
          `already attested to ${priorVote.batch_hash.slice(0, 16)}, now seeing ${batch.hash.slice(0, 16)} — refusing`);
        _metrics.equivocation_refused = (_metrics.equivocation_refused || 0) + 1;
        return;
      }
      // Same (round, author, batch) arriving again — fall through to in-memory
      // dedup. Re-signing is safe (ML-DSA is randomized, same payload → valid
      // but non-identical signature; both are equally valid attestations).
    }

    // From the activation the batch names the parents its certificate will
    // carry, and the ack signs them (they are in the batch hash). Sign only a
    // parent set every receiver will accept: each parent stored here, of the
    // previous round, one per author, a quorum of that round's committee. A
    // batch whose parents are not all stored yet waits for them (they arrive
    // by gossip, or are asked for, see _armFetch); this node never signs on a
    // batch's word. Nothing is recorded in votes_seen until the batch passes.
    if (parentsBoundAt(batch.round)) {
      const t = batch.created_at;
      if (!Number.isSafeInteger(t) || t <= 0 || t > nowMs() + BATCH_TIME_MAX_AHEAD_MS) {
        _metrics.batches_rejected_time++;
        log.warn(`Round ${_currentRound}: rejected batch from ${batch.author_node_id} round ${batch.round}: time ${t} is missing or more than ${BATCH_TIME_MAX_AHEAD_MS} ms ahead`);
        return;
      }
      const pc = _batchParentsCheck(batch);
      if (pc.error) {
        _metrics.batches_rejected_parents++;
        log.warn(`Round ${_currentRound}: rejected batch from ${batch.author_node_id} round ${batch.round}: ${pc.error}`);
        return;
      }
      if (pc.missing) {
        _parkBatchForParents(batch, data, pc.missing);
        return;
      }
    }

    // Deduplicate — already processed this batch in this session.
    if (_peerBatches.has(batch.author_node_id)) {
      if (_peerBatches.get(batch.author_node_id).hash === batch.hash) {
        // Re-send our cached ack to the batch author via direct stream so the
        // cert can reach quorum. Fires when the author re-broadcasts their batch
        // on a retry tick (implicit retry path — #46).
        const cachedAcks = _batchAcks.get(batch.hash);
        const myAck = cachedAcks ? cachedAcks.find(a => a.acker_node_id === nodeId) : null;
        if (myAck) {
          try {
            const ackBuf = encode("BatchAck", {
              batchHash: hexToBytes(batch.hash),
              ackerNodeId: nodeId,
              signature: hexToBytes(myAck.signature),
              signedAt: myAck.signed_at,
            });
            if (typeof network.sendAckDirect === "function") {
              network.sendAckDirect(ackBuf, batch.author_node_id)
                .then(ok => { if (!ok) network.publish(network.TOPICS.CONSENSUS, ackBuf); })
                .catch(() => network.publish(network.TOPICS.CONSENSUS, ackBuf));
            } else {
              network.publish(network.TOPICS.CONSENSUS, ackBuf);
            }
            _metrics.acks_rebroadcast = (_metrics.acks_rebroadcast || 0) + 1;
          } catch (err) {
            log.warn(`Failed to re-send ack for ${batch.hash.slice(0, 16)}: ${err.message}`);
          }
        }
        return;
      }
      // Different hash from same author — fall through to process normally
      // (equivocation check above already passed; edge case from DB write failure).
    }

    _peerBatches.set(batch.author_node_id, batch);
    _metrics.batches_received++;

    // Fire-and-forget tx pre-verification on the crypto pool: these txs reach
    // commit a round-plus later, so their client signatures are already checked
    // off-thread by then (commit's sync verify remains the correctness path).
    if (preVerifyTxs && Array.isArray(batch.txs) && batch.txs.length > 0) {
      try { preVerifyTxs(batch.txs); } catch { /* pre-verification is advisory */ }
    }

    // Persist the commitment BEFORE signing + broadcasting. If we crash
    // after persist but before broadcast, restart is safe: peer re-sends
    // the same batch, we see the prior-vote record, re-sign harmlessly.
    // If we crashed between sign+broadcast and persist, restart would allow
    // a fresh attestation to a potentially different batch — which is the
    // exact fork scenario we're closing.
    try {
      dag.recordSeenVote(batch.round, batch.author_node_id, batch.hash, parentsBoundAt(batch.round));
    } catch (err) {
      log.warn(`Round ${batch.round}: failed to persist vote commitment: ${err.message}`);
      if (parentsBoundAt(batch.round)) {
        const key = `${batch.round}|${batch.author_node_id}`;
        _unstoredVotes.set(key, { round: batch.round, batch_hash: batch.hash });
        _storeInTurn({ write: () => {
          dag.recordSeenVote(batch.round, batch.author_node_id, batch.hash, true);
          _unstoredVotes.delete(key);
        } });
      }
      // Proceed anyway — in-memory dedup is fallback for this message.
    }

    // Ack-filter: refuse to attest for a peer whose last AE-observed state
    // diverges from ours at the same committed_round. Symmetric — every
    // honest node applies the rule, so a divergent peer gets no acks and
    // their certs never reach quorum. Pairs with the threshold halt: halt
    // protects us when WE'RE wrong, filter protects us when THEY'RE wrong.
    // The seen-vote was already persisted above so we don't forget what we
    // saw — we just don't put our signature on it.
    //
    // Catch-up race guard: skip the refusal during the cache-lag race
    // where either side is mid-hydration. Two sub-cases:
    //
    //   • selfReady=false: our own state_root is briefly partial during
    //     snapshot install / cert-tail replay. Refusing peer's batch on
    //     a difference WE introduced would be wrong (the joiner would
    //     starve the cluster of its own ack-contribution).
    //
    //   • peerReady=false (cached): peer just transitioned catching_up →
    //     ready and is producing again, but our AE cache (≤
    //     ANTI_ENTROPY_INTERVAL_MS old) still says non-ready. Their
    //     state_root is fully hydrated by now (snapshot install is
    //     atomic via runInTransaction); the cache is stale, not the
    //     peer. Exempt to avoid a false-positive in the staleness window.
    //
    // Persistent malicious-non-ready peers are NOT handled here — they're
    // caught by anti-entropy._reconcileWithPeer's time-bounded halt
    // escalation, which forces byzantine_fork halt after
    // CONSENSUS.SYNC_DIVERGENCE_GRACE_MS of persistent divergence
    // regardless of joinState. Once that fires, the peer self-halts and
    // stops producing batches, so this code path never sees them again.
    const _selfReady = _joinState === "ready";
    const _peerReady = typeof peerJoinState === "function"
      ? peerJoinState(batch.author_node_id) === "ready"
      : true;
    if (
      _selfReady && _peerReady
      && typeof isPeerDivergent === "function"
      && isPeerDivergent(batch.author_node_id)
    ) {
      // Only refuse acks once the cluster has reached the BFT divergence threshold
      // (f+1 peers). A single divergent peer can be a lagging rejoiner — refusing
      // it depletes quorum margin and causes liveness failure when combined with
      // any other disconnection. Safety is preserved by _maybeHalt in anti-entropy,
      // which fires haltDueToByzantineFork at the same threshold.
      const dCount = typeof divergentPeers === "function" ? divergentPeers().length : 0;
      const threshold = bftHaltThreshold(_getCommittee().length);
      if (dCount >= threshold) {
        _metrics.acks_refused_divergent_peer = (_metrics.acks_refused_divergent_peer || 0) + 1;
        log.warn(`Round ${_currentRound}: refusing ack to ${batch.author_node_id} — ${dCount}/${threshold} divergent peers at last AE poll`);
        return;
      }
      log.debug(`Round ${_currentRound}: ack-filter: ${batch.author_node_id.slice(-8)} is divergent but ${dCount}/${threshold} below threshold — ack proceeds`);
    }

    _onceStored(batch.round, () => _ackPeerBatch(batch));
  }

  function _ackPeerBatch(batch) {
    if (parentsBoundAt(batch.round) && !_getCommittee(batch.round).includes(batch.author_node_id)) _outsiderBatchRound.set(batch.author_node_id, batch.round);
    // Send ack — signed_at carries this node's wall-clock at sign time and
    // is bound into the signature scope (BFT Time).
    const ack = createBatchAck(batch.hash, nodeId, nowMs(), privateKey);
    _recordAck(batch.hash, ack);

    try {
      const ackBuf = encode("BatchAck", {
        batchHash: hexToBytes(batch.hash),
        ackerNodeId: nodeId,
        signature: hexToBytes(ack.signature),
        signedAt: ack.signed_at,
      });
      if (typeof network.sendAckDirect === "function") {
        network.sendAckDirect(ackBuf, batch.author_node_id).then(ok => {
          if (ok) {
            _metrics.acks_sent_direct++;
          } else {
            _metrics.acks_sent_fallback++;
            network.publish(network.TOPICS.CONSENSUS, ackBuf);
          }
        }).catch(() => {
          _metrics.acks_sent_fallback++;
          network.publish(network.TOPICS.CONSENSUS, ackBuf);
        });
      } else {
        network.publish(network.TOPICS.CONSENSUS, ackBuf);
      }
    } catch (err) {
      log.warn(`Failed to send ack for batch ${batch.hash.slice(0, 16)}: ${err.message}`);
    }

    log.debug(`Round ${_currentRound}: received batch from ${batch.author_node_id} (${(batch.txs || []).length} txs)`);
  }

  /**
   * From the activation: may this node sign `batch`'s parent set?
   * { ok } | { missing: [hash] } | { error }. Bounded: at most one parent per
   * registered node, each looked up once in the local store, nothing fetched.
   */
  function _batchParentsCheck(batch) {
    const r = batch.round;
    const ph = batch.parent_hashes || [];   // an empty list does not travel
    if (!Array.isArray(ph)) return { error: "parents are not a list" };
    if (r <= 1) return ph.length === 0 ? { ok: true } : { error: "a round 1 batch names parents" };
    if (new Set(ph).size !== ph.length) return { error: "names a parent twice" };
    const committee = _getCommittee(r - 1) || [];
    let registered = 0;
    try { registered = Number(typeof getNodeCount === "function" ? getNodeCount() : 0) || 0; } catch { registered = 0; }
    const cap = Math.max(committee.length, registered);
    if (ph.length > cap) return { error: `names ${ph.length} parents, more than the ${cap} nodes` };
    const q = quorumSize(committee.length);
    if (ph.length < q) return { error: `names ${ph.length} parents, fewer than the round ${r - 1} committee quorum of ${q}` };
    const parents = [];
    const missing = [];
    for (const h of ph) {
      if (typeof h !== "string" || h.length === 0) return { error: "names an empty parent hash" };
      const c = _certMeta(h);
      if (c) parents.push(c); else missing.push(h);
    }
    if (missing.length > 0) return { missing };
    const authors = new Set();
    for (const c of parents) {
      if (c.round !== r - 1) return { error: `names a round ${c.round} certificate as a round ${r - 1} parent` };
      if (authors.has(c.author_node_id)) return { error: `names two certificates of ${c.author_node_id}` };
      authors.add(c.author_node_id);
    }
    if (!_parentsHoldQuorum(r, parents, _getCommittee)) {
      return { error: `fewer than a quorum of round ${r - 1} committee parents` };
    }
    return { ok: true };
  }

  /**
   * Hold a batch until the parents it names are stored. One entry per
   * (round, author), the first batch seen (a second batch for the key is
   * the author's equivocation and is dropped); only rounds within the vote
   * horizon and at most two ahead of ours, so an author holds at most a few
   * entries and the map stays bounded whatever a peer sends.
   */
  function _parkBatchForParents(batch, data, missing) {
    const key = `${batch.round}|${batch.author_node_id}`;
    const prior = _batchesAwaitingParents.get(key);
    if (prior && prior.hash !== batch.hash) {
      _metrics.equivocation_refused = (_metrics.equivocation_refused || 0) + 1;
      log.error(`EQUIVOCATION detected from ${batch.author_node_id} at round ${batch.round}: ` +
        `already holding ${prior.hash.slice(0, 16)} for its parents, now seeing ${batch.hash.slice(0, 16)}: refusing`);
      return;
    }
    if (!prior && batch.round > _currentRound + 2) {
      _metrics.batches_parked_dropped++;
      return;
    }
    if (!prior && _batchesAwaitingParents.size >= _parkedBatchCap()) {
      _metrics.batches_parked_dropped++;
      return;
    }
    _batchesAwaitingParents.set(key, {
      round: batch.round, author: batch.author_node_id, hash: batch.hash, data, missing: new Set(missing),
      parkedAt: prior ? prior.parkedAt : performance.now(),   // monotonic: a wall clock set back must not put off the back-fill
      heldAt: prior ? prior.heldAt : performance.now(), fetches: prior ? prior.fetches : 0,
    });
    _armFetch();
    if (!prior) _metrics.batches_parked_parents++;
    log.debug(`Round ${_currentRound}: holding batch from ${batch.author_node_id} round ${batch.round}: waiting on ${missing.length} parent(s)`);
  }

  // A held batch's author has the parents it names. Once gossip had FETCH_AFTER_MS to bring them this node asks
  // that author for exactly those it lacks: FETCH_TRIES times a batch and one request an author at a time. Authors
  // outside the committee share FETCH_OUTSIDERS places, so they cannot keep this node busy. What comes is checked
  // like gossip. What is still missing then is left to the back-fill.
  const FETCH_AFTER_MS = 200;
  const FETCH_TRIES = 5;
  const FETCH_OUTSIDERS = 4;
  const _fetching = new Map();                      // author → is it in the committee
  let _fetchTimer = null;

  function _armFetch() {
    if (_fetchTimer || typeof fetchCertificates !== "function") return;
    _fetchTimer = setTimeout(() => {
      _fetchTimer = null;
      if (!_running) return;
      _attempt("ask for missing parents", _fetchMissingParents);
      if ([..._batchesAwaitingParents.values()].some((e) => e.fetches < FETCH_TRIES)) _armFetch();
    }, FETCH_AFTER_MS);
  }

  function _fetchMissingParents() {
    const now = performance.now();
    for (const e of _batchesAwaitingParents.values()) {
      if (e.fetches >= FETCH_TRIES || now - e.heldAt < FETCH_AFTER_MS || _fetching.has(e.author)) continue;
      const member = _getCommittee(e.round).includes(e.author);
      if (!member && [..._fetching.values()].filter((m) => !m).length >= FETCH_OUTSIDERS) continue;
      const wanted = _missingBelow(e.missing);
      if (wanted.length === 0) continue;
      e.fetches++;
      _fetching.set(e.author, member);
      _metrics.parent_fetches++;
      Promise.resolve().then(() => fetchCertificates(e.author, wanted, Math.max(1, e.round - 1)))
        .then(async (bufs) => {
          const asked = new Set(wanted);
          for (const buf of bufs || []) {           // one at a time, with room for other work in between
            try { await handleIncomingCertificate(buf, asked); } catch (err) {
              log.warn(`Round ${e.round}: a certificate asked of ${e.author} could not be taken: ${err.message}`);
            }
            await new Promise((next) => setImmediate(next));
          }
        })
        .catch((err) => log.debug(`Round ${e.round}: parents asked of ${e.author} did not come: ${err.message}`))
        .finally(() => { _fetching.delete(e.author); });
    }
  }

  /** The certificates to ask for: a missing one that is here but waits for its own parents stands for those. */
  function _missingBelow(hashes) {
    const wanted = [];
    const seen = new Set(hashes);
    for (const h of seen) {                         // grows while it is walked
      if (dag.getCertificate(h)) continue;
      const waiting = _pendingCerts.get(h);
      if (waiting) waiting.missing.forEach((p) => seen.add(p));
      else wanted.push(h);
    }
    return wanted;
  }

  function _parkedBatchCap() {
    let n = _getCommittee().length;
    try { n = Math.max(n, Number(typeof getNodeCount === "function" ? getNodeCount() : 0) || 0); } catch { /* committee size */ }
    return Math.max(1, n) * (CONSENSUS.VOTES_RETENTION_ROUNDS + 3);
  }

  /** A certificate was stored: re-run held batches whose parents are all here now. */
  function _queueParkedBatchDrain() {
    if (_batchesAwaitingParents.size === 0 || _parkedBatchDrainQueued) return;
    _parkedBatchDrainQueued = true;
    queueMicrotask(() => {
      _parkedBatchDrainQueued = false;
      _drainParkedBatches();
    });
  }

  function _drainParkedBatches() {
    const ready = [];
    for (const [key, e] of _batchesAwaitingParents) {
      for (const h of [...e.missing]) {
        let present = false;
        try { present = !!dag.getCertificate(h); } catch { present = false; }
        if (present) e.missing.delete(h);
      }
      if (e.missing.size === 0) {
        _batchesAwaitingParents.delete(key);
        ready.push(e);
      }
    }
    for (const e of ready) {
      _metrics.batches_unparked++;
      try { handleIncomingBatch(e.data); } catch (err) { log.warn(`held batch from ${e.author} round ${e.round}: ${err.message}`); }
    }
    return ready.length;
  }

  function _pruneParkedBatchesBefore(cutoffRound) {
    for (const [key, e] of _batchesAwaitingParents) {
      if (e.round < cutoffRound) _batchesAwaitingParents.delete(key);
    }
  }

  // ── Ack handling ─────────────────────────────────────────────────────────

  /**
   * Handle an incoming BatchAck from a peer (via CONSENSUS topic).
   */
  function handleIncomingAck(data) {
    if (!_running) return;

    let ack;
    try {
      const ackMsg = decode("BatchAck", data);
      // protobuf encodes int64 as Long when > 2^32; coerce to plain Number.
      // Safe up to 2^53 (year ~285K) — way past any realistic timestamp.
      const signedAtRaw = ackMsg.signedAt;
      const signedAt = typeof signedAtRaw === "object" && signedAtRaw !== null
        ? Number(signedAtRaw.toString())
        : Number(signedAtRaw || 0);
      ack = {
        batch_hash: bytesToHex(ackMsg.batchHash) || "",
        acker_node_id: ackMsg.ackerNodeId || "",
        signature: bytesToHex(ackMsg.signature) || "",
        signed_at: signedAt,
      };
    } catch (err) {
      log.warn(`Failed to decode incoming ack: ${err.message}`);
      return;
    }

    if (!ack.batch_hash || !ack.acker_node_id || !ack.signature) {
      log.warn("Rejected ack with missing fields");
      return;
    }
    if (!Number.isInteger(ack.signed_at) || ack.signed_at <= 0) {
      log.warn(`Rejected ack from ${ack.acker_node_id} — invalid signed_at: ${ack.signed_at}`);
      return;
    }

    // Verify ack signature
    const ackerKey = getNodeKey(ack.acker_node_id);
    if (!ackerKey) {
      log.warn(`Rejected ack from unregistered node ${ack.acker_node_id}`);
      return;
    }
    const result = verifyBatchAck(ack, ackerKey);
    if (!result.valid) {
      log.warn(`Rejected invalid ack from ${ack.acker_node_id}: ${result.error}`);
      return;
    }

    // Store and check
    _recordAck(ack.batch_hash, ack);
    _metrics.acks_received++;

    // If this ack is for our batch, try to create certificate
    if (ack.batch_hash === _myBatch?.hash) {
      _tryCreateCertificate();
    }
  }

  /**
   * Record an ack, deduplicating by acker node.
   */
  function _recordAck(batchHash, ack) {
    if (!batchHash || !ack || !ack.acker_node_id) return;
    if (!_batchAcks.has(batchHash)) _batchAcks.set(batchHash, []);
    const acks = _batchAcks.get(batchHash);
    if (!acks.find(a => a.acker_node_id === ack.acker_node_id)) {
      acks.push(ack);
    }
  }

  // ── Certificate creation ─────────────────────────────────────────────────

  function _tryCreateCertificate() {
    // Retry/reconcile timers call this directly, bypassing _beginRound's guard;
    // a node that reverted to syncing would keep sealing with no committee acks
    // and crash in computeMedianTimestamp. Suppress at every entry point.
    if (!_canProduce()) return;
    if (_myCertificateCreated || !_myBatch) return;
    // From the activation a batch is sealed only in its own round: after the
    // round moved on without it, a late ack must not seal it under the new
    // round's label (its hash names the old round and the old parents). Its
    // records go back to the mempool when the next round begins.
    if (parentsBoundAt(_currentRound) && _myBatch.round !== _currentRound) return;

    // Filter to committee-member acks only. Non-committee peers (late-
    // joiners, recently-rotated-out nodes) may also send acks for
    // network responsiveness, but only committee members count toward
    // the BFT quorum. Without this filter, the cert author may seal a
    // cert with 2f+1 ack signatures that includes non-committee signers.
    // That cert verifies fine at runtime (peers do the same lenient
    // count), but FAILS snapshot-install verification in joiners
    // (snapshot-handler.js applies the strict committee-membership rule
    // at line 640: `if (!committeeSet.has(signer)) continue`). The two
    // layers using two different rules for "valid quorum ack" was the
    // 2026-05-05 incident where wiped-n5 couldn't re-sync because the
    // peer's snapshot anchor cert had a non-committee ack from n4.
    // Keeping rules consistent across cert-seal and snapshot-verify
    // closes that gap.
    const allAcks = _batchAcks.get(_myBatch.hash) || [];
    const committeeSet = new Set(_getCommittee(_currentRound));
    const acks = allAcks.filter(a => committeeSet.has(a.acker_node_id));
    const quorum = _getQuorum();

    // quorum < 1 means no committee is known (e.g. forced ready before the state
    // installed); sealing would crash computeMedianTimestamp on an empty ack set.
    if (quorum < 1 || acks.length < quorum) return;

    // §1 Own-cert equivocation defense (no new storage — reuses the
    // existing certs table). If a cert authored by us at this round
    // already exists (from a prior process instance that persisted it
    // before crashing), don't create a second one. Adopt the existing
    // one and re-broadcast to shake off any GossipSub loss.
    const existingOwn = dag.getCertificateByAuthorRound(nodeId, _currentRound);
    if (existingOwn) {
      // A cert sealed after advancing carries an earlier batch under this round's label; the batch
      // cut for this round can then never seal, so its txs go back to the mempool instead of vanishing.
      if (existingOwn.batch?.hash !== _myBatch.hash) {
        const sealed = new Set((existingOwn.batch?.txs || []).map(t => t.tx_id));
        const orphaned = (_myBatch.txs || []).filter(t => !sealed.has(t.tx_id));
        _metrics.my_batches_superseded++;
        if (orphaned.length > 0) {
          const requeued = _requeueTxs(orphaned);
          log.warn(`Round ${_currentRound}: own cert already sealed an earlier batch, front-requeued ${requeued}/${orphaned.length} txs to mempool`);
        }
      }
      log.info(`Round ${_currentRound}: own cert exists from prior session — reusing instead of re-signing`);
      _roundCertificates.set(nodeId, existingOwn);
      _myCertificateCreated = true;
      _noteOwnCertSealed(existingOwn);
      // Re-broadcast in case peers missed it
      try {
        const certBuf = encode("Certificate", serializeCertificate(existingOwn));
        if (certBuf.length <= CONSENSUS.CERTIFICATE_MAX_BYTES) {
          network.publish(network.TOPICS.CERTIFICATES, certBuf);
        }
      } catch (err) {
        log.warn(`Round ${_currentRound}: re-broadcast of existing own cert failed: ${err.message}`);
      }
      _tryAdvanceRound();
      return;
    }

    // From the activation the certificate names exactly the parents its batch
    // named (and the acks signed), fixed when the batch was made with a parent
    // quorum (#370). Before it: every certificate of the previous round held
    // at seal time, as before.
    let parentHashes;
    if (Array.isArray(_myBatch.parent_hashes)) {
      parentHashes = _myBatch.parent_hashes;
    } else {
      const parentCerts = _currentRound > 1 ? dag.getCertificatesByRound(_currentRound - 1) : [];
      // Between the activation and a later binding round (a network that ran
      // the rule before parents were bound): the batch names no parents, so
      // the seal waits for a quorum of distinct previous-round committee
      // parents, as it did there. No timeout fallback; retried as acks and
      // parent certificates arrive.
      if (_currentRound > 1 && activeAtRound(_currentRound) && !parentsBoundAt(_currentRound)) {
        const parentCommittee = new Set(_getCommittee(_currentRound - 1));
        const backers = new Set(parentCerts.filter(c => parentCommittee.has(c.author_node_id)).map(c => c.author_node_id));
        if (backers.size < quorumSize(parentCommittee.size)) {
          _metrics.seals_waiting_parents++;
          return;
        }
      }
      parentHashes = parentCerts.map(c => c.hash);
    }

    const cert = createCertificate(
      _currentRound, nodeId, _myBatch, acks, parentHashes, privateKey
    );

    // Persist. If the SQLite connection is busy (snapshot serve in
    // flight on the same connection) the save is deferred — leave
    // _myCertificateCreated unset and skip broadcast so the next
    // round retries with a fresh cert. Cert is in memory only at
    // this point; nothing to clean up.
    const persisted = _saveCertAndNotify(cert);
    if (!persisted) {
      _scheduleNextRound(100);
      return;
    }
    _roundCertificates.set(nodeId, cert);
    _myCertificateCreated = true;
    _metrics.own_certs_sealed++;
    _noteOwnCertSealed(cert);

    // Broadcast on CERTIFICATES topic (enforce size limit)
    try {
      const certBuf = encode("Certificate", serializeCertificate(cert));
      if (certBuf.length > CONSENSUS.CERTIFICATE_MAX_BYTES) {
        log.error(`Round ${_currentRound}: certificate too large (${certBuf.length} bytes, max ${CONSENSUS.CERTIFICATE_MAX_BYTES}) — not broadcast`);
      } else {
        network.publish(network.TOPICS.CERTIFICATES, certBuf);
      }
    } catch (err) {
      log.error(`Failed to broadcast certificate: ${err.message}`);
    }

    _metrics.certs_created++;
    // INFO-level so this surfaces in info.log too — diff author's view
    // against the receiver's "Rejected certificate ... my committee at R"
    // line to spot gossip-lag asymmetry at sealing time.
    const committeeShort = _getCommittee(_currentRound).map(id => id.slice(-8)).join(",");
    const ackerShort = acks.map(a => (a.acker_node_id || "").slice(-8)).join(",");
    log.debug(`Round ${_currentRound}: cert sealed (${acks.length} acks [${ackerShort}], ${(cert.batch.txs || []).length} txs) | author's committee view: [${committeeShort}] (size=${_getCommittee(_currentRound).length}, quorum=${_getQuorum()})`);

    _tryAdvanceRound();
  }

  // ── Sealed-but-never-committed recovery ──────────────────────────────────

  /** Track our own sealed certificate while its txs are uncommitted. */
  function _noteOwnCertSealed(cert) {
    if (!cert || !cert.hash) return;
    const txs = (cert.batch && cert.batch.txs) || [];
    if (txs.length > 0 && !_sealedAwaiting.has(cert.hash)) {
      _sealedAwaiting.set(cert.hash, { round: cert.round, txs });
    }
  }

  /**
   * Records that waited here and are in a peer's certificate now. Nobody else answers for them, and that certificate
   * may never be reached: they are followed as this node's own, and leave the disk only once they are settled.
   */
  function _leaveToPeer(cert, txs) {
    if (txs.length > 0) _sealedAwaiting.set(cert.hash, { round: cert.round, txs, peer: true });
  }

  function _forgetPeerEntry(entry) {
    if (entry.peer) mempool.forget(entry.txs.map((t) => t.tx_id));
  }

  // Rounds looked back at start: every requeue attempt fits in the window;
  // anything older is left to the cert GC sweep, which records it.
  function _rehydrateWindowRounds() { return _requeueAfterRounds() * (SEALED_REQUEUE_MAX_ATTEMPTS + 1); }

  function _heldIds(entries = _replay) { return new Set(entries.flatMap((e) => e.txs.map((t) => t.tx_id))); }
  function _replayEntries() { return _replayOut ? [_replayOut.entry, ..._replay] : _replay; }

  function _replayMeta(key, value) {
    return typeof dag.setConsensusMeta === "function" && _attempt("store the records to put back", () => dag.setConsensusMeta(key, JSON.stringify(value)));
  }

  /**
   * After an install: every own record that is not settled, from every own certificate kept, however long
   * this node was away, in its first order. An install deletes the txs only this node had committed (its side of a split), so a
   * certificate that looked settled can be open again, and no other node will propose those txs.
   */
  function _holdForReplay() {
    if (!nodeId || typeof dag.iterateCertsByAuthor !== "function") return;
    const seen = new Set(), byRound = new Map();
    const first = new Map();                        // tx_id → its round at an earlier install, whose certificate may be gone
    const take = (round, list) => {
      let taken = 0;
      for (const t of list) {
        // A rotation is due at its round, not after the others.
        if (!t || !t.tx_id || t.tx_type === TX_TYPES.COMMITTEE_ROTATION || seen.has(t.tx_id) || _txSettled(t.tx_id)) continue;
        seen.add(t.tx_id);
        const r = first.get(t.tx_id) ?? round;
        if (byRound.has(r)) byRound.get(r).push(t); else byRound.set(r, [t]);
        taken++;
      }
      return taken > 0;
    };
    let found = 0;
    try {
      for (const [round, ids] of _storedReplay()) for (const id of ids) if (!first.has(id)) first.set(id, round);
      _clearOldRefusals(_madeBy(dag.iterateCertsByAuthor(nodeId)));
      for (const e of _replayEntries()) take(e.round, e.txs);
      for (const cert of dag.iterateCertsByAuthor(nodeId)) if (take(cert.round, (cert.batch && cert.batch.txs) || [])) found++;
    } catch (err) {
      log.warn(`Sealed recovery: could not read own certificates: ${err.message}`);
      return;
    }
    const certificates = byRound.size;
    if (certificates > 0) {
      // One that is still open here can need a removed one too: after them.
      for (const e of _sealedAwaiting.values()) take(_currentRound, e.txs);
      take(_currentRound, (_myBatch && _myBatch.txs) || []);
      take(_currentRound, mempool.getAll());
    }
    const held = [];
    for (const [round, txs] of [...byRound].sort((a, b) => a[0] - b[0])) {
      for (let i = 0; i < txs.length; i += BATCH_TX_SOFT_CAP) held.push({ round, txs: txs.slice(i, i + BATCH_TX_SOFT_CAP) });
    }
    // Tracked until now, or waiting here: they go back in this order instead.
    for (const [hash, entry] of _sealedAwaiting) {
      entry.txs = entry.txs.filter((t) => t && !seen.has(t.tx_id));
      if (entry.txs.length === 0) _sealedAwaiting.delete(hash);
    }
    const stored = held.length > 0 || first.size > 0;
    if (_replayOut) mempool.forget(_replayOut.entry.txs.map((t) => t.tx_id).filter(_txSettled));
    _replay = held;
    _replayOut = null;
    _replayDone = 0;
    let kept = true;
    if (stored) {
      // The progress first: an old one must never count for the new list.
      kept = _replayMeta(REPLAY_AT_META_KEY, { done: 0, out: [] })
        && _replayMeta(REPLAY_META_KEY, held.map((e) => [e.round, e.txs.map((t) => t.tx_id)]));
      mempool.takeOut([...seen]);
      if (typeof dag.saveMempoolTx === "function") {
        for (const e of held) {
          const save = () => { for (const t of e.txs) dag.saveMempoolTx(t); };
          kept = _attempt("store the records to put back", () => (typeof dag.runInTransaction === "function" ? dag.runInTransaction(save) : save())) && kept;
        }
      }
    }
    // Refused, the next start holds them again.
    if (kept && typeof dag.setConsensusMeta === "function") _attempt("note that the own records are held", () => dag.setConsensusMeta(REPLAY_DUE_META_KEY, ""));
    _metrics.sealed_rehydrated += found;
    if (found > 0) log.info(`Sealed recovery: ${seen.size} own record(s) from ${certificates} certificate(s) go back one certificate at a time`);
  }

  /** The list on disk: [round, tx ids] in order. It stays there when all are back, for the order at a next install. */
  function _storedReplay() {
    const list = typeof dag.getConsensusMeta === "function" ? JSON.parse(dag.getConsensusMeta(REPLAY_META_KEY) || "[]") : [];
    return Array.isArray(list) ? list : [];
  }

  /** At start: what a stop left of it. Its records are in the stored mempool, in the stored own batch or in an own certificate. */
  function _restoreReplay() {
    const list = _storedReplay();
    if (list.length === 0) return;
    const at = JSON.parse(dag.getConsensusMeta(REPLAY_AT_META_KEY) || "{}");
    _replayDone = Number(at.done) || 0;
    const out = Array.isArray(at.out) && at.out.length > 0 ? list[_replayDone - 1] : null;
    const rest = list.slice(_replayDone);
    const bodies = new Map(mempool.getAll().map((t) => [t.tx_id, t]));
    const missing = new Set([...(out ? [out] : []), ...rest].flatMap(([, ids]) => ids).filter((id) => !bodies.has(id) && !_txSettled(id)));
    const find = (txs) => { for (const t of txs || []) if (t && missing.delete(t.tx_id)) bodies.set(t.tx_id, t); };
    if (missing.size > 0) _attempt("read the stored own batch", () => find(JSON.parse(dag.getConsensusMeta(OWN_BATCH_META_KEY) || "{}").txs));
    if (missing.size > 0) for (const cert of dag.iterateCertsByAuthor(nodeId)) find(cert.batch && cert.batch.txs);
    if (missing.size > 0) log.warn(`Sealed recovery: ${missing.size} record(s) to put back are stored nowhere here`);
    const entryOf = ([round, ids]) => ({ round, txs: ids.map((id) => bodies.get(id)).filter(Boolean) });
    _replay = rest.map(entryOf);
    mempool.takeOut(_replay.flatMap((e) => e.txs.map((t) => t.tx_id)));
    if (out) _replayOut = { entry: entryOf(out), spent: new Set() };
  }

  /**
   * Once a round: the next certificate's records go back once each one of the last is settled or given up. No
   * time limit: a later one put back before them would leave in front of them, and be refused for good.
   */
  function _releaseReplay() {
    if (_joinState !== "ready" || (_replay.length === 0 && !_replayOut) || !requeueActive(nowMs())) return;
    let changed = false;
    for (;;) {
      if (_replayOut) {
        if (_putBack(_replayOut)) break;
        mempool.forget(_replayOut.entry.txs.map((t) => t.tx_id));
        _replayOut = null;
        changed = true;
      }
      if (_replay.length === 0 || _currentRound - _replay[0].round < _requeueAfterRounds()) break;
      _replayOut = { entry: _replay.shift(), spent: new Set() };
      _replayDone++;
      changed = true;
    }
    if (!changed) return;
    _replayMeta(REPLAY_AT_META_KEY, { done: _replayDone, out: _replayOut ? _replayOut.entry.txs.map((t) => t.tx_id) : [] });
  }

  /**
   * Its open records that are nowhere go to the front of the mempool: at first all, later one that expired
   * there. False once none is open. Given up are only one the mempool refuses for what it is,
   * and one whose certificates others reached and that did not settle in all its tries (never before the
   * binding round, where that is not known).
   */
  function _putBack({ entry, spent }) {
    const open = entry.txs.filter((t) => !spent.has(t.tx_id) && !_txSettled(t.tx_id));
    if (open.length === 0) return false;
    const underway = new Set([...((_myBatch && _myBatch.txs) || []), ...[..._sealedAwaiting.values()].flatMap((e) => e.txs)].map((t) => t.tx_id));
    let back = 0;
    for (const tx of [...open].reverse()) {         // each goes to the front, so the first one last
      if (underway.has(tx.tx_id)) continue;
      const res = mempool.addFront(tx, nowMs(), { accepted: true });
      if (res.added) back++;
      else if (res.reason !== "duplicate") spent.add(tx.tx_id);
    }
    _metrics.sealed_txs_requeued += back;
    if (back > 0) log.warn(`Round ${_currentRound}: own certificate from round ${entry.round} was undone by a snapshot install, requeued ${back}/${entry.txs.length} txs, ${_replay.length} certificate(s) to go`);
    return open.some((t) => !spent.has(t.tx_id));
  }

  /**
   * At start, find this node's own stored certificates from recent rounds whose
   * txs are not settled and track them again. One indexed lookup per round.
   * Records waiting in _replay keep their turn there.
   */
  function _rehydrateSealedAwaiting() {
    if (!nodeId || typeof dag.getCertificateByAuthorRound !== "function") return;
    const from = Math.max(1, _currentRound - _rehydrateWindowRounds());
    const held = _heldIds();
    let found = 0;
    try {
      // Up to and including the current round: from the deterministic-commit
      // activation the join cap can start a node on the round of its own last
      // certificate (sealed, but that round never reached a quorum here). If
      // no later certificate names it, the requeue is the only way its txs
      // commit.
      for (let r = from; r <= _currentRound; r++) {
        const cert = dag.getCertificateByAuthorRound(nodeId, r);
        if (!cert || _sealedAwaiting.has(cert.hash)) continue;
        const txs = ((cert.batch && cert.batch.txs) || []).filter(t => !t || !held.has(t.tx_id));
        _clearOldRefusals(_madeBy([cert]));
        if (txs.some(t => t && t.tx_id && !_txSettled(t.tx_id))) {
          _sealedAwaiting.set(cert.hash, { round: cert.round, txs });
          found++;
        }
      }
    } catch (err) {
      log.warn(`Sealed recovery: could not read own certificates: ${err.message}`);
      return;
    }
    _metrics.sealed_rehydrated += found;
    if (found > 0) log.info(`Sealed recovery: tracking ${found} own certificate(s) from rounds ${from}..${_currentRound} with uncommitted txs`);
  }

  /**
   * A tx is settled once it is committed or explicitly rejected, not when a mempool had no room or time for it
   * once, or when a certificate that held it went uncommitted: a later one can still commit it.
   */
  function _txSettled(txId) {
    if (dag.getTx(txId)) return true;
    const row = typeof dag.getTxRejection === "function" ? dag.getTxRejection(txId) : null;
    return !!row && !TX_REJECTION_UNJUDGED.has(row.reason);
  }

  /**
   * At start, and when own records are put back after a snapshot. A record is accepted again after a refusal, and signed into a batch at madeAt: that refusal is
   * not about it. Its row may still be there when the node stopped before the database took it away.
   */
  function _clearOldRefusals(made) {
    if (typeof dag.deleteTxRejection !== "function") return;
    const old = [];
    for (const [txs, madeAt] of made) {
      if (!Number.isSafeInteger(madeAt)) continue;
      for (const t of txs) {
        const row = t && t.tx_id ? dag.getTxRejection(t.tx_id) : null;
        if (row && row.rejected_at_ms < madeAt) old.push(t.tx_id);
      }
    }
    // Only now: a database may refuse a write while certificates are read from it.
    for (const id of old) _attempt("take away an old refusal", () => dag.deleteTxRejection(id));
  }

  /** From the binding round an own certificate has its batch's time; before it, one of its signers'. */
  function* _madeBy(certs) {
    for (const cert of certs) if (parentsBoundAt(cert.round)) yield [(cert.batch && cert.batch.txs) || [], cert.timestamp];
  }

  /**
   * Run on every round advance. A certificate is looked at once, when it is
   * _requeueAfterRounds() old (nothing is read before that, so this costs one
   * pass per tx-bearing certificate, never per round). Settled txs are
   * dropped; still-unsettled ones go back to the front of the mempool (fresh
   * receive time, so TTL eviction does not take them at once), up to
   * SEALED_REQUEUE_MAX_ATTEMPTS per tx. Before the activation it requeues
   * nothing and only counts.
   *
   * Never writes a rejection: a tx left alone may still commit later, and the
   * cert GC sweep records it only when its certificate is pruned uncommitted.
   */
  function _checkSealedAwaiting() {
    _releaseReplay();
    if (_sealedAwaiting.size === 0) return;
    const after = _requeueAfterRounds();
    let allowed = null;
    const halves = [];
    // The newest first: what goes back goes to the front, so the oldest comes out ahead.
    for (const [hash, entry] of [..._sealedAwaiting].sort((a, b) => b[1].round - a[1].round)) {
      // At once, and not after the rounds below: a stored record counts as waiting wherever that is asked.
      if (entry.peer && entry.txs.every((t) => _txSettled(t.tx_id))) {
        _sealedAwaiting.delete(hash);
        _forgetPeerEntry(entry);
        continue;
      }
      if (!entry.reachChecked && parentsBoundAt(entry.round) && _currentRound - 1 >= entry.round + UNREACHABLE_CHECK_ROUNDS) {
        const reached = _reachedByOthers(hash, entry.round);
        if (reached === true) entry.reachChecked = true;
        if (reached === false) {
          entry.txs = entry.txs.filter((t) => t && t.tx_id);
          const tries = (t) => _unreachableRequeues.get(t.tx_id) || 0;
          for (const t of entry.txs) {
            if (tries(t) !== UNREACHABLE_REQUEUE_MAX_ATTEMPTS) continue;
            _unreachableRequeues.set(t.tx_id, UNREACHABLE_REQUEUE_MAX_ATTEMPTS + 1);   // counted once
            _metrics.sealed_unreachable_budget_spent++;
          }
          // The others do not wait with those past their quick tries: such a one may be why nobody has it.
          const quick = entry.txs.filter((t) => tries(t) < UNREACHABLE_REQUEUE_MAX_ATTEMPTS);
          if (quick.length > 0 && allowed === null) allowed = requeueActive(nowMs());
          if (quick.length > 0 && allowed) {
            entry.txs = entry.txs.filter((t) => tries(t) >= UNREACHABLE_REQUEUE_MAX_ATTEMPTS);
            _requeueUnreachable({ ...entry, txs: quick });
            _forgetPeerEntry({ ...entry, txs: quick });
          }
          if (entry.txs.length === 0) { _sealedAwaiting.delete(hash); continue; }
        }
      }
      if (_currentRound - (entry.heldAt ?? entry.round) < after) continue;
      _sealedAwaiting.delete(hash);

      const open = entry.txs.filter(t => t && t.tx_id && !_txSettled(t.tx_id));
      if (open.length === 0) {
        for (const t of entry.txs) if (t && t.tx_id) _requeueAttempts.delete(t.tx_id);
        continue;
      }
      if (allowed === null) allowed = requeueActive(nowMs());
      if (!allowed) {
        _metrics.sealed_requeue_before_activation += open.length;
        log.warn(`Round ${_currentRound}: own certificate from round ${entry.round} still uncommitted after ${_currentRound - entry.round} rounds (${open.length} txs); requeue starts at the activation`);
        continue;
      }
      // All past their quick tries and nobody has them: one may be why. Half goes back now, the rest one round after
      // the certificate of that half is looked at: together they would share one again, and none would end up alone.
      // A record can so commit before one that was ahead of it here. Otherwise neither ever would.
      if (!entry.reachChecked && !entry.heldAt && open.length > 1 && open.every((t) => _unreachableRequeues.get(t.tx_id) > UNREACHABLE_REQUEUE_MAX_ATTEMPTS)) {
        const wait = new Set(open.splice(Math.ceil(open.length / 2)));
        halves.push([hash, { ...entry, txs: [...wait], heldAt: _currentRound + 1 }]);
        entry.txs = entry.txs.filter((t) => !wait.has(t));
      }
      let requeued = 0;
      let spent = 0;
      for (const tx of [...open].reverse()) {       // each goes to the front, so the first one last
        // A certificate nobody is known to have is no try: it could not have settled anything. Before the
        // binding round that is not asked.
        const attempts = (_requeueAttempts.get(tx.tx_id) || 0) + (entry.reachChecked || !parentsBoundAt(entry.round) ? 1 : 0);
        if (attempts > SEALED_REQUEUE_MAX_ATTEMPTS) {
          _requeueAttempts.delete(tx.tx_id);
          if (_replayOut && entry.reachChecked) _replayOut.spent.add(tx.tx_id);
          spent++;
          continue;
        }
        const r = mempool.addFront(tx, nowMs(), { accepted: true });
        if (r && r.added) {
          _requeueAttempts.set(tx.tx_id, attempts);
          requeued++;
        } else if (!(r && r.reason === "duplicate")) {
          // Not queued (tombstoned, too large): nothing will seal it again, so stop tracking it.
          _requeueAttempts.delete(tx.tx_id);
        }
      }
      _forgetPeerEntry(entry);
      _metrics.sealed_txs_requeued += requeued;
      _metrics.sealed_requeue_budget_spent += spent;
      log.warn(`Round ${_currentRound}: ${entry.peer ? "a peer's" : "own"} certificate from round ${entry.round} still uncommitted after ${_currentRound - entry.round} rounds, requeued ${requeued}/${open.length} txs${spent ? `, ${spent} past the requeue budget` : ""}`);
    }
    for (const [hash, entry] of halves) _sealedAwaiting.set(hash, entry);
    // Bound the attempt maps: an entry whose tx settled, or that left the
    // mempool without being sealed again, would otherwise stay forever.
    for (const attemptsMap of [_requeueAttempts, _unreachableRequeues]) {
      if (attemptsMap.size <= 10000) continue;
      const tracked = new Set();
      for (const e of _sealedAwaiting.values()) for (const t of e.txs) if (t && t.tx_id) tracked.add(t.tx_id);
      for (const id of [...attemptsMap.keys()]) {
        if (_txSettled(id) || (!mempool.has(id) && !tracked.has(id))) attemptsMap.delete(id);
      }
    }
  }

  /**
   * Does any certificate of another committee member at the newest full round
   * (current - 1) reach this node's certificate `hash` of round `round`
   * through parent links? true / false, or null when it cannot be told yet
   * (no other member's certificate stored at that round, or a certificate on
   * the way is not stored) or the span is past UNREACHABLE_CHECK_MAX_SPAN.
   * Every certificate from the binding round names only round - 1 parents,
   * so the walk is one round per step, at most one certificate per author
   * per round, read from the local store only.
   */
  function _reachedByOthers(hash, round) {
    const top = _currentRound - 1;
    if (top - round > UNREACHABLE_CHECK_MAX_SPAN) return null;
    const committee = new Set(_getCommittee(top));
    let level = new Set();
    for (const c of dag.getCertificatesByRound(top)) {
      if (c.author_node_id !== nodeId && committee.has(c.author_node_id)) level.add(c.hash);
    }
    if (level.size === 0) return null;
    let unknown = false;
    for (let r = top; r > round && level.size > 0; r--) {
      const next = new Set();
      for (const h of level) {
        const m = _certMeta(h);
        if (!m) { unknown = true; continue; }
        for (const p of m.parent_hashes) {
          if (p === hash) return true;
          next.add(p);
        }
      }
      level = next;
    }
    return unknown ? null : false;
  }

  /** Put the open txs of an own certificate nobody can reach back at the front of the mempool. */
  function _requeueUnreachable(entry) {
    const open = entry.txs.filter(t => t && t.tx_id && !_txSettled(t.tx_id));
    _metrics.sealed_certs_unreachable++;
    let requeued = 0;
    for (const tx of [...open].reverse()) {         // each goes to the front, so the first one last
      const attempts = (_unreachableRequeues.get(tx.tx_id) || 0) + 1;
      const r = mempool.addFront(tx, nowMs(), { accepted: true });
      if (r && r.added) {
        _unreachableRequeues.set(tx.tx_id, attempts);
        requeued++;
      } else if (!(r && r.reason === "duplicate")) {
        _unreachableRequeues.delete(tx.tx_id);
      }
    }
    _metrics.sealed_unreachable_txs_requeued += requeued;
    log.warn(`Round ${_currentRound}: ${entry.peer ? "a peer's" : "own"} certificate from round ${entry.round} is reached by no other member's certificate, requeued ${requeued}/${open.length} txs`);
  }

  // ── Certificate reception ────────────────────────────────────────────────

  /**
   * Handle an incoming certificate from a peer (via CERTIFICATES topic).
   */
  async function handleIncomingCertificate(data, asked = null) {
    if (!_running) return;

    // Don't wake on certificates — they're just data to store.
    // Only batches are an invitation to participate in a round.

    // Enforce size limit
    if (data && data.length > CONSENSUS.CERTIFICATE_MAX_BYTES) {
      log.warn(`Rejected oversized certificate: ${data.length} bytes (max ${CONSENSUS.CERTIFICATE_MAX_BYTES})`);
      return;
    }

    const unreadable = messageProblem("Certificate", data, _currentRound);
    if (unreadable) {
      _metrics.messages_unreadable++;
      log.warn(`Rejected incoming certificate: it ${unreadable}`);
      return;
    }

    let cert;
    try {
      cert = deserializeCertificate(decode("Certificate", data));
    } catch (err) {
      log.warn(`Failed to decode incoming certificate: ${err.message}`);
      return;
    }

    // An answer to a request by hash brings what was asked for, once.
    if (asked && !asked.delete(cert.hash)) return;

    // Skip if already persisted or already parked
    if (dag.getCertificate(cert.hash)) return;
    if (_pendingCerts.has(cert.hash)) return;

    // Full verification — use the committee AT this cert's wave, not current.
    // Committee is wave-stable, so cert.round maps to the cert's wave's
    // committee. Every node computes the same value from the same DAG, so
    // ack-count validation matches what the author used when signing.
    // The gate resolves author and acker keys here (the worker has no DAG) and
    // verifies on the pool so a catch-up burst can't block the loop.
    const result = await _certGate.verify(cert);
    const committeeAtCertRound = result.committee;
    const quorum = result.quorum;
    // A concurrent handler may have persisted this cert while we awaited verify.
    if (dag.getCertificate(cert.hash)) return;
    if (!result.valid) {
      // Extra context on rejection — surfaces gossip-lag asymmetry where
      // author and validator computed different committees from different
      // local DAG states at cert.round. Diff this line on author vs.
      // validator side to see exactly where they disagreed.
      const ackerIds = (cert.acknowledgments || []).map(a => (a.acker_node_id || "").slice(-8)).join(",");
      const committeeShort = committeeAtCertRound.map(id => id.slice(-8)).join(",");
      log.warn(`Rejected certificate from ${cert.author_node_id} round ${cert.round}: ${result.error} | my committee at R=${cert.round}: [${committeeShort}] (size=${committeeAtCertRound.length}, quorum=${quorum}) | cert ackers: [${ackerIds}]`);
      return;
    }

    // CertificateWaiter: if any parent is missing from the DAG, park the cert
    // and reprocess when the missing parent lands. Ensures no peer cert gets
    // dropped for arriving before its causal history has propagated.
    const missing = (cert.parent_hashes || []).filter(h => h && !dag.getCertificate(h));
    if (missing.length > 0) {
      _parkPendingCert(cert, missing);
      _metrics.certs_parked++;
      log.debug(`Round ${cert.round}: parked cert from ${cert.author_node_id} — waiting on ${missing.length} parent(s)`);
      return;
    }

    _metrics.certs_received++;
    _recordArrivalDelay(cert);
    _processVerifiedCertificate(cert);
  }

  /**
   * Persist, emit save events, and flush any pending certs whose last
   * missing parent is this one.
   *
   * better-sqlite3 throws "This database connection is busy executing
   * a query" if a write is attempted while a streaming iterator
   * (snapshot serving) is live on the same connection. This is a
   * transient condition — the iterator finishes within milliseconds.
   * Treat it as deferrable rather than fatal: log + skip this tick,
   * the cert is still in memory and will retry on the next round.
   * Letting it bubble crashes the node (crash observed 2026-05-05
   * round 800 during concurrent snapshot serve to two reconnecting
   * peers).
   *
   * For OWN cert: caller is `_tryCreateCertificate` from `_beginRound`.
   * Skipping the save without setting `_myCertificateCreated` lets the
   * next round retry naturally. Brief liveness hiccup, no state loss.
   *
   * For PEER cert: caller is `_processVerifiedCertificate`. Skipping
   * the save means we don't notify save-event listeners. Peer will
   * re-broadcast (or anti-entropy will pull) — idempotent via the
   * `dag.getCertificate()` dedup guard in handleIncomingCertificate.
   *
   * Returns true if persisted, false if deferred.
   */
  function _saveCertAndNotify(cert) {
    try {
      dag.saveCertificate(cert);
    } catch (err) {
      const msg = (err && err.message) || "";
      if (msg.includes("database connection is busy")) {
        log.warn(`Round ${cert.round}: cert save deferred — SQLite connection busy (snapshot serve in flight); will retry`);
        return false;
      }
      throw err;
    }
    _onCertSaved(cert);
    _flushPendingForParent(cert.hash);
    _queueParkedBatchDrain();
    return true;
  }

  /**
   * Final step for a verified cert whose parents are all present. Runs after
   * the initial receive OR after a waiter unblock. Idempotent via the
   * dag.getCertificate() guard in handleIncomingCertificate.
   */
  function _processVerifiedCertificate(cert) {
    // From the deterministic-commit activation (judged on the certificate's
    // round) a certificate must name a quorum of previous-round committee
    // parents (#370). The waiter only gets here once every parent is stored,
    // so the verdict is the same on every node. Before it, nothing changes.
    if (cert.round > 1 && activeAtRound(cert.round)
      && !_parentsHoldQuorum(cert.round, (cert.parent_hashes || []).map(h => dag.getCertificate(h)), _getCommittee)) {
      _metrics.certs_rejected_parents++;
      log.warn(`Rejected certificate from ${cert.author_node_id} round ${cert.round}: fewer than a quorum of round ${cert.round - 1} committee parents`);
      return;
    }
    _saveCertAndNotify(cert);

    // Track if current round — peer is in sync and actively participating.
    // Committee membership is now a pure function of DAG state (saveCertificate
    // above is enough), so no local mutation here.
    // A parent arrived: a batch held for a parent quorum may now go out.
    if (cert.round === _currentRound - 1 && parentsBoundAt(_currentRound) && !_myBatch) {
      _tryProduceBatch();
    } else if (cert.round === _currentRound - 1 && activeAtRound(_currentRound) && !parentsBoundAt(_currentRound)
      && _myBatch && !_myCertificateCreated) {
      // Before a later binding round: a seal held for a parent quorum may now go ahead.
      _tryCreateCertificate();
    }
    if (cert.round === _currentRound) {
      _roundCertificates.set(cert.author_node_id, cert);
      _tryAdvanceRound();
    } else if (cert.round < _currentRound && cert.round > 0 && onCommit) {
      // Late-cert anchor re-trigger.
      //
      // Quorum for round-advance (2f+1 of committee) can be met before all
      // committee certs at the round have arrived. _tryAdvanceRound fires
      // onCommit with whatever's in _roundCertificates at that moment, and
      // Bullshark's _checkAnchorCommit reads dag.getCertificatesByRound —
      // also limited to certs that already landed. If support for the
      // anchor's leader is short by exactly the cert that hasn't arrived
      // yet, the anchor is permanently lost: subsequent gossip saves the
      // late cert to the DAG, but nothing re-runs the check for that
      // earlier round. Hits non-committee joiners hardest because they
      // never have their *own* cert in the round-advance snapshot.
      //
      // Fix: when a cert lands for an earlier round, re-invoke
      // bullshark.onRoundComplete for the relevant vote round (the cert's
      // own round if even, or the next round if this is a propose-round
      // cert that may be the missing leader). Bullshark idempotently
      // gates on _lastCommittedRound + even-round-only, so re-calls for
      // already-committed or odd rounds are safe no-ops.
      const voteRound = cert.round % 2 === 0 ? cert.round : cert.round + 1;
      try {
        const certs = dag.getCertificatesByRound(voteRound);
        onCommit(certs, voteRound);
      } catch (err) {
        log.debug(`Late-cert anchor re-check at round ${voteRound} failed: ${err.message}`);
      }
    }

    // Remove committed txs from our mempool
    const inCert = new Map((cert.batch?.txs || []).filter(t => t.tx_id).map(t => [t.tx_id, t]));
    // From the records rule only the record itself counts, not a copy under its id: the commit passes over a copy.
    const goes = recordsBoundAtRound(cert.round) ? (id, held) => _sameRecord(held, inCert.get(id)) : null;
    if (inCert.size > 0 && !parentsBoundAt(cert.round)) mempool.remove([...inCert.keys()], goes);
    else if (inCert.size > 0) _leaveToPeer(cert, mempool.takeOut([...inCert.keys()], goes));

    log.debug(`Round ${cert.round}: received certificate from ${cert.author_node_id} (${(cert.batch?.txs || []).length} txs)`);
  }

  /** Is `copy` the record held here? Its id covers all but the signature; other fields do not travel. */
  function _sameRecord(held, copy) {
    try { return (held.signature || "") === (copy.signature || "") && verifyTxId(copy); } catch { return false; }
  }

  /**
   * Park a verified cert whose parents aren't all in the DAG yet. Indexed
   * by each missing parent hash for O(1) flush on parent arrival.
   */
  function _parkPendingCert(cert, missingParents) {
    const missingSet = new Set(missingParents);
    _pendingCerts.set(cert.hash, { cert, missing: missingSet, parkedAt: performance.now() });
    for (const parentHash of missingSet) {
      if (!_pendingByParent.has(parentHash)) _pendingByParent.set(parentHash, new Set());
      _pendingByParent.get(parentHash).add(cert.hash);
    }
  }

  /**
   * §2 cert-waiter GC: drop parked certs whose round falls behind the
   * cert-GC horizon. Their parents are either pruned or will never arrive,
   * and consensus has already committed past their round — holding them
   * in memory is pointless and unbounded under adversarial conditions.
   * Also cleans up `_pendingByParent` entries that only referenced
   * now-dropped children so the parent-indexed map stays bounded.
   */
  function _prunePendingCertsBefore(cutoffRound) {
    if (_pendingCerts.size === 0) return 0;

    const toDrop = [];
    for (const [childHash, entry] of _pendingCerts) {
      if (entry.cert.round < cutoffRound) toDrop.push(childHash);
    }
    if (toDrop.length === 0) return 0;

    for (const childHash of toDrop) {
      const entry = _pendingCerts.get(childHash);
      _pendingCerts.delete(childHash);
      if (!entry) continue;
      for (const parentHash of entry.missing) {
        const siblings = _pendingByParent.get(parentHash);
        if (!siblings) continue;
        siblings.delete(childHash);
        if (siblings.size === 0) _pendingByParent.delete(parentHash);
      }
    }
    _metrics.pending_certs_pruned = (_metrics.pending_certs_pruned || 0) + toDrop.length;
    log.debug(`Pending-cert GC: dropped ${toDrop.length} stale waiters (round < ${cutoffRound})`);
    return toDrop.length;
  }

  /**
   * When a cert is saved, check whether it unblocks any parked children.
   * Recursive via _processVerifiedCertificate → _saveCertAndNotify.
   */
  function _flushPendingForParent(parentHash) {
    const waiters = _pendingByParent.get(parentHash);
    if (!waiters || waiters.size === 0) return;
    _pendingByParent.delete(parentHash);

    for (const childHash of waiters) {
      const entry = _pendingCerts.get(childHash);
      if (!entry) continue;
      entry.missing.delete(parentHash);
      if (entry.missing.size === 0) {
        _pendingCerts.delete(childHash);
        _metrics.certs_unblocked++;
        _processVerifiedCertificate(entry.cert);
      }
    }
  }

  /**
   * Parents can land without passing through this module (catch-up sync and
   * the restart back-fill store certificates directly). Flush every waiter
   * whose missing parent is now stored. Returns how many were unblocked.
   */
  function recheckPendingCerts() {
    // Held batches too: their parents may have come in the same way.
    _queueParkedBatchDrain();
    if (_pendingByParent.size === 0) return 0;
    const before = _metrics.certs_unblocked;
    for (const parentHash of [..._pendingByParent.keys()]) {
      let present = false;
      try { present = !!dag.getCertificate(parentHash); } catch { present = false; }
      if (present) _flushPendingForParent(parentHash);
    }
    return _metrics.certs_unblocked - before;
  }

  /** Oldest parked certificate: { round, ageMs } of the lowest round, or null. */
  function oldestPendingCert() {
    let best = null;
    const now = performance.now();
    for (const { cert, parkedAt } of _pendingCerts.values()) {
      if (!best || cert.round < best.round) best = { round: cert.round, ageMs: now - parkedAt };
    }
    // A batch held for its parents waits on round - 1 certificates in the same
    // way, so the back-fill fetches them (one bounded catch-up pull a pass).
    for (const e of _batchesAwaitingParents.values()) {
      if (!best || e.round < best.round) best = { round: e.round, ageMs: now - e.parkedAt };
    }
    return best;
  }

  // ── Round advancement ────────────────────────────────────────────────────

  function _tryAdvanceRound() {
    // Byzantine-fork halt freezes both production and round counter. Without
    // this gate, peer certs would still bump _currentRound while we're
    // halted — defeating "rounds don't grow on divergence" and making
    // post-halt forensics harder (the round at which divergence was first
    // detected drifts forward).
    if (_byzantineForkHalt) return;

    const quorum = _getQuorum();
    if (_roundQuorumCount() < quorum) return;
    if (!_myBatch && parentsBoundAt(_currentRound)) {
      // The round is decided: waiting longer for a late parent would only leave this node without a batch in it.
      // (In the pause before a round _myBatch still holds the last round's batch, so that pause runs its time.)
      const round = _currentRound;
      if (_parentWaitTimer) { clearTimeout(_parentWaitTimer); _parentWaitTimer = null; }
      _parentWaitRound = round;
      _tryProduceBatch();
      if (_currentRound !== round) return;   // that sealed it and advanced
    }
    if (_holdForOwnCertificate()) return;
    if (_ownCertWaitTimer) { clearTimeout(_ownCertWaitTimer); _ownCertWaitTimer = null; }

    _metrics.rounds_advanced++;
    _lastRoundAdvanceAt = nowMs();
    log.debug(`Round ${_currentRound}: advancing (${_roundCertificates.size}/${_getCommittee().length} certificates)`);

    // Clear timers
    if (_roundTimer) { clearTimeout(_roundTimer); _roundTimer = null; }
    if (_retryTimer) { clearTimeout(_retryTimer); _retryTimer = null; }

    // Notify Bullshark
    if (onCommit) {
      const certs = Array.from(_roundCertificates.values());
      try {
        onCommit(certs, _currentRound);
      } catch (err) {
        log.error(`Bullshark commit failed at round ${_currentRound}: ${err.message}`);
      }
    }

    // Advance
    _currentRound++;
    _reloadRoundCertificates();

    // Requeue txs from our own certificates that no committed anchor reached.
    try {
      _checkSealedAwaiting();
    } catch (err) {
      log.warn(`sealed-cert recovery check failed: ${err.message}`);
    }

    // §1 votes_seen auto-prune. We only need the last few rounds' commitments
    // (old rounds can't be re-entered). Pruning here — tied to round advance
    // — means the table is bounded to ~VOTES_RETENTION_ROUNDS × committee_size
    // rows forever, with no separate timer or GC job.
    try {
      const cutoff = _currentRound - CONSENSUS.VOTES_RETENTION_ROUNDS;
      // The floor is stored before the rows go, so a crash between the two leaves it high, never low.
      if (cutoff > _votesFloor && activeAtRound(_currentRound) && typeof dag.setConsensusMeta === "function") {
        dag.setConsensusMeta(VOTES_FLOOR_META_KEY, cutoff);
        _votesFloor = cutoff;
      }
      if (cutoff > 0 && dag.pruneVotesSeenBefore) dag.pruneVotesSeenBefore(cutoff);
      // Batches held for parents: the same horizon (they could not be signed).
      if (cutoff > 0 && _batchesAwaitingParents.size > 0) _pruneParkedBatchesBefore(cutoff);
    } catch (err) {
      log.debug(`votes_seen prune failed: ${err.message}`);
    }

    // §2 cert-waiter GC. `_pendingCerts` holds certs parked because their
    // parent hasn't arrived yet. If a parked cert's round falls behind the
    // cert-GC horizon (currentRound - GC_DEPTH), consensus has committed past
    // it and the cert can never unblock (its parent is pruned or never will
    // land). Drop it outright so the waiter maps stay bounded even under
    // adversarial or long-partition conditions.
    try {
      const gcDepth = CONSENSUS.GC_DEPTH;
      if (gcDepth && gcDepth > 0) {
        const cutoff = _currentRound - gcDepth;
        if (cutoff > 0) _prunePendingCertsBefore(cutoff);
      }
    } catch (err) {
      log.debug(`pending-cert prune failed: ${err.message}`);
    }

    // Continuous production: always schedule the next round. Short delay so
    // gossip has time to deliver peer certs for round-R before we freeze
    // parent_hashes for R+1. Chain extension is what lets late-arriving
    // tx-carrying certs get swept into a future anchor commit.
    _scheduleNextRound(CONSENSUS.BATCH_WAIT_MS);
  }

  // ── Helpers ──────────────────────────────────────────────────────────────

  function _getQuorum() {
    // Pass the round: a no-arg getActiveCommittee picks the latest rotation
    // regardless of effective_round, prematurely inflating quorum at a boundary.
    return computeQuorum(_getCommittee(_currentRound).length);
  }

  // Wire format ser/de for Batch/BatchAck/Certificate lives in
  // ./certificate-codec — single source of truth for both gossipsub
  // broadcast (this file) and framed sync (sync-handler.js).

  // Watchdog bounds non-ready states so a node never zombies. syncing's
  // observability is owned by halt-status (stuck_syncing reason); the
  // watchdog only acts on catching_up that drags past its threshold —
  // peer GC'd faster than we synced, current target is unreachable, flip
  // back to syncing so the next AE tick requests a fresher snapshot.
  const STUCK_CATCHING_UP_MS = CONSENSUS.ROUND_TIMEOUT_MS * 10;
  let _watchdogTimer = null;

  function enterSyncMode() {
    _setJoinState("syncing");
    if (_syncEnteredAt === 0) _syncEnteredAt = nowMs();
    _catchingUpEnteredAt = 0;
    _catchUpTarget = 0;
    log.notice("Entering sync mode — suppressing round production");
    _startWatchdog();
  }

  // syncing → catching_up. Called by snapshot-handler after the install's
  // contract verification passes. peerCommittedRound is the cluster head
  // the cert tail must reach before catching_up can promote to ready.
  function markSnapshotInstalled(round, peerCommittedRound = 0) {
    if (_joinState !== "syncing") {
      log.debug(`markSnapshotInstalled ignored — joinState=${_joinState}`);
      return;
    }
    const target = _joinRound(Math.max(round, dag.getLatestRound()) + 1);
    if (target > _currentRound) {
      const oldRound = _currentRound;
      _currentRound = target;
      _resetRoundState();
      if (_roundTimer) { clearTimeout(_roundTimer); _roundTimer = null; }
      log.notice(`Round advanced after snapshot: ${oldRound} → ${_currentRound}`);
    }
    _setJoinState("catching_up");
    _syncEnteredAt = 0;
    _catchingUpEnteredAt = nowMs();
    _catchUpTarget = Math.max(0, peerCommittedRound || round);
    log.notice(`Snapshot installed at round ${round}; catching up to peer head ${_catchUpTarget}`);
    _holdForReplay();
    _resetTailWatch();
    _startWatchdog();
  }

  // catching_up → ready. Anti-entropy calls this after asserting the cert
  // tail reached _catchUpTarget AND our state_merkle_root matches 2f+1 of
  // authorized peers. peerLatestRound is the cluster's current head used
  // to floor _currentRound for the resumed production.
  function markCaughtUp(peerLatestRound = 0) {
    if (_joinState !== "catching_up") {
      log.debug(`markCaughtUp ignored — joinState=${_joinState}`);
      return;
    }
    if (_exitToReady(peerLatestRound)) log.notice(`Caught up , ready at round ${_currentRound}`);
  }

  // Public override: forces a direct transition to ready from any state.
  // Retained for tests that drive _currentRound for setup, and for the
  // safety-floor branch in anti-entropy._runSnapshotFallback failure path.
  // Live happy-path callers should prefer markSnapshotInstalled +
  // markCaughtUp so the AE state-root assertion gates the transition.
  function exitSyncMode(peerLatestRound = 0) {
    if (_exitToReady(peerLatestRound)) log.notice(`Exiting sync mode , ready at round ${_currentRound}`);
  }

  function _exitToReady(peerLatestRound) {
    // Never go ready while a snapshot install is pending: the marker clears only on
    // verified go-live, so a set marker means partial state and promoting would sign
    // a root this node cannot reproduce (the node3 fake-ready incident, 2026-07-08).
    const installMarker = typeof dag.getConsensusMeta === "function"
      ? dag.getConsensusMeta(SNAPSHOT_INSTALL_MARKER_KEY) : null;
    if (installMarker && String(installMarker).startsWith("in_progress")) {
      log.warn(`Refusing ready: snapshot install still pending (${installMarker}) , staying ${_joinState}`);
      return false;
    }
    const fromDag = dag.getLatestRound();
    const target = _joinRound(Math.max(peerLatestRound, fromDag) + 1);
    if (target > _currentRound) {
      const oldRound = _currentRound;
      _currentRound = target;
      _resetRoundState();
      if (_roundTimer) { clearTimeout(_roundTimer); _roundTimer = null; }
      log.notice(`Round resynced: ${oldRound} → ${_currentRound} (peer latest: ${peerLatestRound}, dag latest: ${fromDag})`);
    }
    _setJoinState("ready");
    _syncEnteredAt = 0;
    _catchingUpEnteredAt = 0;
    _catchUpTarget = 0;
    // Reset the halt-detector timestamp so the node gets a fresh grace window
    // after sync recovery. Without this, _lastRoundAdvanceAt reflects the
    // pre-halt epoch (potentially 30+ min stale) and computeHaltStatus fires
    // sub_quorum immediately on the first _isConsensusHalted() call after exit.
    _lastRoundAdvanceAt = nowMs();
    _stopWatchdog();
    if (_running) _scheduleNextRound(0);

    // Sync finished — registry now current, so re-run the handshake with any peer
    // we rejected ("not in registry") while mid-catch-up stale.
    if (network && typeof network.reHandshakeUnauthorized === "function") {
      network.reHandshakeUnauthorized();
    }
    return true;
  }

  let _tailCompleteLogged = false;
  let _tailCompleteAt = 0;
  let _tailStuckWarned = false;

  // Per catching_up cycle: a new install can start one while the watchdog is still running.
  function _resetTailWatch() {
    _tailCompleteLogged = false;
    _tailCompleteAt = 0;
    _tailStuckWarned = false;
  }

  function _startWatchdog() {
    if (_watchdogTimer) return;
    _resetTailWatch();
    const tick = Math.max(500, Math.floor(CONSENSUS.ROUND_TIMEOUT_MS / 2));
    _watchdogTimer = safeSetInterval(_watchdogCheck, tick, "narwhal.watchdog");
  }

  function _stopWatchdog() {
    if (_watchdogTimer) { clearInterval(_watchdogTimer); _watchdogTimer = null; }
  }

  function _watchdogCheck() {
    if (!_running || _joinState === "ready") { _stopWatchdog(); return; }
    if (_joinState !== "catching_up" || _catchingUpEnteredAt === 0) return;
    const elapsed = nowMs() - _catchingUpEnteredAt;
    if (elapsed <= STUCK_CATCHING_UP_MS) return;
    // Tail complete, only the promotion poll pending; reverting here restarted
    // a multi-minute snapshot on slow links.
    if (dag.getLatestRound() >= _catchUpTarget) {
      if (!_tailCompleteLogged) {
        log.info(`Watchdog: cert tail reached target ${_catchUpTarget} after ${Math.floor(elapsed / 1000)}s; holding catching_up until a peer confirms the state root`);
        _tailCompleteLogged = true;
        _tailCompleteAt = nowMs();
      }
      // Promotion that never comes means our root differs from the peers'; anti-entropy
      // resyncs that case, this makes it visible on nodes that log at warn.
      const held = nowMs() - _tailCompleteAt;
      if (!_tailStuckWarned && held > CONSENSUS.SELF_SYNC_DIVERGENCE_GRACE_MS * 2) {
        log.warn(`Watchdog: cert tail complete for ${Math.floor(held / 1000)}s but not promoted to ready; our state root likely differs from the peers'`);
        _tailStuckWarned = true;
      }
      return;
    }
    log.warn(`Watchdog: catching_up stalled ${Math.floor(elapsed / 1000)}s (target=${_catchUpTarget}, dag=${dag.getLatestRound()}) — reverting to syncing for fresh snapshot`);
    _setJoinState("syncing");
    _catchingUpEnteredAt = 0;
    _catchUpTarget = 0;
    if (_syncEnteredAt === 0) _syncEnteredAt = nowMs();
  }

  function joinState() { return _joinState; }
  function catchUpTarget() { return _catchUpTarget; }
  function committeeSize() { return _getCommittee().length; }
  function byzantineForkHalt() { return _byzantineForkHalt ? { ..._byzantineForkHalt } : null; }

  return {
    start,
    stop,
    currentRound,
    enterSyncMode,
    exitSyncMode,
    markSnapshotInstalled,
    markCaughtUp,
    joinState,
    catchUpTarget,
    committeeSize,
    haltDueToByzantineFork,
    clearByzantineForkHalt,
    byzantineForkHalt,
    handleIncomingBatch,
    handleIncomingAck,
    getCachedAckBuf(batchHashHex, ackerNodeId) {
      const acks = _batchAcks.get(batchHashHex);
      if (!acks) return null;
      const myAck = acks.find(a => a.acker_node_id === ackerNodeId);
      if (!myAck) return null;
      try {
        return encode("BatchAck", {
          batchHash: hexToBytes(batchHashHex),
          ackerNodeId,
          signature: hexToBytes(myAck.signature),
          signedAt: myAck.signed_at,
        });
      } catch { return null; }
    },
    handleIncomingCertificate,
    isStaleGossip,
    lastRoundAdvanceAt: () => _lastRoundAdvanceAt,

    /**
     * Re-scan the DAG for certificates at the current round and update
     * _roundCertificates, then attempt to advance. Called by anti-entropy
     * after a gap-pull so certs deposited via the sync path (which bypasses
     * handleIncomingCertificate) become visible to _tryAdvanceRound without
     * waiting for the next retry tick.
     */
    reconcileCurrentRound: () => {
      if (_byzantineForkHalt) return;
      try {
        const dagCerts = dag.getCertificatesByRound(_currentRound);
        for (const cert of dagCerts) {
          if (!_roundCertificates.has(cert.author_node_id)) {
            _roundCertificates.set(cert.author_node_id, cert);
          }
        }
      } catch (err) {
        log.debug(`reconcileCurrentRound: DAG read failed: ${err.message}`);
      }
      _tryAdvanceRound();
    },

    /**
     * Force-prune parked cert waiters below `cutoffRound`. Normally fires
     * on every round advance (§2 GC). Exposed here for ops diagnostics
     * ("I see pendingCerts stuck, drop anything older than X") and to let
     * tests exercise the prune path without driving a full round cycle.
     * Returns the number of parked certs dropped.
     */
    prunePendingCertsBefore: (cutoff) => _prunePendingCertsBefore(cutoff),

    /**
     * Park an already-verified cert whose parents aren't in the DAG yet.
     * Mirrors the internal path used by handleIncomingCertificate when
     * parent hashes are missing. Exposed for ops recovery scenarios and
     * for tests that need to populate the waiter state without running
     * the full signature-verification pipeline.
     *
     * Caller is responsible for ensuring the cert is valid — this
     * bypasses the verification that handleIncomingCertificate performs.
     */
    parkPendingCert: (cert, missingParents) => _parkPendingCert(cert, missingParents),

    /** Count of currently-parked cert waiters (ops diagnostic). */
    pendingCertCount: () => _pendingCerts.size,

    /** Restart back-fill hooks: re-check parked certificates, oldest parked one. */
    recheckPendingCerts,
    oldestPendingCert,

    /** Test hooks: drive the sealed-but-never-committed recovery directly. */
    _noteOwnCertSealed: (cert) => _noteOwnCertSealed(cert),
    _checkSealedAwaiting: () => _checkSealedAwaiting(),
    stats: () => ({
      round: _currentRound,
      running: _running,
      joinState: _joinState,
      batchesThisRound: _peerBatches.size,
      certificatesThisRound: _roundCertificates.size,
      pendingCerts: _pendingCerts.size,
      batchesAwaitingParents: _batchesAwaitingParents.size,
      sealedAwaitingCommit: _sealedAwaiting.size + _replay.length,
      quorum: _getQuorum(),
      activeParticipants: _getCommittee().length,
      registeredNodes: getNodeCount(),
      mempoolSize: mempool.size(),
      lastRoundAdvanceAt: _lastRoundAdvanceAt,
      syncEnteredAt: _syncEnteredAt,
      catchingUpEnteredAt: _catchingUpEnteredAt,
      catchUpTarget: _catchUpTarget,
      byzantineForkHalt: _byzantineForkHalt ? { ..._byzantineForkHalt } : null,
      metrics: { ..._metrics },
      arrivalDelay: Object.fromEntries(
        [..._arrivalDelay.entries()].map(([k, v]) => [k, { ...v }])
      ),
    }),
  };
}

module.exports = { createNarwhal };
