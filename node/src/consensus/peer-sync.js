/**
 * @file @tip-protocol/node/src/consensus/peer-sync.js
 * @description Handles certificate sync + tx replay when a new peer connects.
 *
 * After a peer completes the TIP handshake, this module:
 *   1. Syncs missing certificates from the peer (with retry + backoff)
 *   2. Replays transactions from synced certificates through the commit handler
 *   3. Resyncs Narwhal to the latest round
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const { CONSENSUS } = require("../../../shared/protocol-constants");
const { getLogger } = require("../logger");
const { activeAtRound } = require("./deterministic-commit");
const { peerHoldsOurHistory, withinCatchUpTolerance } = require("./held-history");

const log = getLogger("tip.consensus");

/**
 * Sync certificates from a peer with retry and exponential backoff.
 * @param {string} peerId       libp2p peer ID
 * @param {Object} syncHandler  Sync handler instance
 * @param {Object} [opts]
 * @param {number} [opts.fromRound]  Override start round (see sync-handler.syncFromPeer)
 * @returns {Promise<{ imported: number, fromRound: number, toRound: number, peerLatestRound: number }>}
 */
async function syncWithRetry(peerId, syncHandler, { fromRound } = {}) {
  const maxRetries = CONSENSUS.SYNC_MAX_RETRIES;
  const retryBaseMs = CONSENSUS.SYNC_RETRY_BASE_MS;

  for (let attempt = 1; attempt <= maxRetries; attempt++) {
    try {
      return await syncHandler.syncFromPeer(peerId, { fromRound });
    } catch (err) {
      log.warn(`Sync attempt ${attempt}/${maxRetries} from ${peerId.slice(0, 12)} failed: ${err.message}`);
      if (attempt < maxRetries) {
        await new Promise(r => setTimeout(r, attempt * retryBaseMs));
      }
    }
  }
  return { imported: 0, fromRound: 0, toRound: 0, peerLatestRound: 0 };
}

/**
 * Replay transactions from synced certificates through the commit handler.
 * This applies derived state (identities, content, scores, etc.) to the DAG.
 *
 * @param {Object} dag            DAG store
 * @param {Object} commitHandler  Commit handler instance
 * @param {number} fromRound      First round to replay
 * @param {number} toRound        Last round to replay
 * @returns {number} Total committed transactions
 */
function replaySyncedTxs(dag, commitHandler, fromRound, toRound) {
  let committed = 0;
  for (let r = fromRound; r <= toRound; r++) {
    try {
      // The live path judges a whole wave by its anchor cert's BFT time, and
      // commit-time rules key on it. A round no anchor has committed yet is
      // left to bullshark; replaying it here would decide it on a clock the
      // rest of the fleet never used.
      const certTimestamp = anchorTimestampFor(dag, r);
      if (!(certTimestamp > 0)) continue;
      const certs = dag.getCertificatesByRound(r);
      for (const cert of certs) {
        const txs = cert.batch?.txs || [];
        if (txs.length > 0) {
          // Replay synced txs through commit-handler. As of Commit 2 (#13),
          // every tx that touches the `_prev` ring flows through consensus,
          // so prev references are always resolvable in canonical-order
          // replay (Bullshark's total order guarantees the prev tx is
          // already committed by the time we process its referrer).
          const res = commitHandler.commitOrderedTxs(txs, r, { certTimestamp });
          committed += res.committed;
        }
      }
    } catch (err) {
      log.warn(`Failed to replay round ${r}: ${err.message}`);
    }
  }
  return committed;
}

/** BFT time of the anchor cert whose commit covers `round`, or 0 when none has. */
function anchorTimestampFor(dag, round) {
  const commit = dag.getCommitsFromRound(round)[0];
  if (!commit) return 0;
  const anchor = dag.getCertificate(commit.anchor_cert_hash);
  return Number(anchor?.timestamp) || 0;
}

/**
 * Attempt §14 state-snapshot fast-sync from a peer. Returns the snapshot's
 * committed round on success so the caller can start cert-sync from the
 * gap onwards (snapRound + 1), or 0 if no snapshot was installed.
 *
 * A null/undefined snapshotHandler, a peer with no qualifying commit, or
 * any verification failure all resolve to 0 — the caller then falls
 * through to the full cert-replay path. We intentionally do NOT throw:
 * snapshot is an optimisation, cert replay is the correctness-guaranteeing
 * fallback, and a single flaky peer shouldn't block the joiner.
 */
async function tryFastSyncSnapshot(peerId, tipNodeId, { snapshotHandler, bullshark }) {
  if (!snapshotHandler) return 0;
  try {
    const snap = await snapshotHandler.requestSnapshotFromPeer(peerId, {
      minRound: 0,
      requesterNodeId: tipNodeId || "",
    });
    if (!snap || !snap.round) return 0;
    // Advance Bullshark's committed_round counter to peer's CURRENT
    // committed_round (carried in SnapshotHeader.peer_committed_round),
    // not just to the snapshot's anchor round. State at peer's current
    // round is identical to state at snap.round when no commit rows
    // exist between them — verified at install time by the bundle-vs-
    // claim consistency check in snapshot-handler. Without this advance,
    // on idle networks the joiner's counter sticks at snap.round (e.g.
    // 1504) while peer's is much higher (e.g. 5650), and anti-entropy
    // detects a fake "behind by N rounds" gap and loops trying to pull
    // certs that have been GC'd.
    const targetRound = Math.max(snap.peer_committed_round || 0, snap.round);
    if (bullshark?.markOrderedUpTo) bullshark.markOrderedUpTo(targetRound);
    // Adopt peer's network-wide consensus_index so dashboards converge
    // across all nodes (Cosmos/Sui/Aptos pattern). Monotonic — won't go
    // backwards if our local value happens to be higher (mid-run
    // restart with more history). See SnapshotHeader.peer_consensus_index.
    const targetConsensusIndex = Math.max(snap.peer_consensus_index || 0, snap.consensus_index || 0);
    if (bullshark?.setConsensusIndex) bullshark.setConsensusIndex(targetConsensusIndex);
    log.notice(
      `Snapshot fast-sync: installed round=${snap.round} ` +
      `peer_committed_round=${snap.peer_committed_round || snap.round} ` +
      `peer_consensus_index=${targetConsensusIndex} ` +
      `consensus_index=${snap.consensus_index} rows=${snap.rows_installed} ` +
      `peer=${peerId.slice(0, 12)}`
    );
    // Return snap.round (NOT targetRound). The caller uses this as the
    // cert-sync start point: `fromRound = snapRound + 1`. Cert-sync must
    // pull every cert from snap.round+1 onwards — INCLUDING the
    // [snap.round+1, peer_committed_round] window — because the snapshot
    // ships derived state + commits but NOT certificates. Without these
    // certs, the joiner's local DAG has no way to populate the K-round
    // window used by participants.getActiveCommittee for runtime committee
    // derivation.
    //
    // Live fingerprint (2026-05-02): node 2 installed snap at round=98
    // with peer_committed_round=146; this code previously returned 146,
    // sync started at 147, all peer certs after 147 referenced parents in
    // the [99, 146] gap that node 2 didn't have, every cert was parked,
    // node 2's K-window saw only its own certs, derived quorum=1, shipped
    // 1-ack certs, node 1 (full DAG) rejected them with quorum=2 → halt.
    //
    // Bullshark counter (markOrderedUpTo above) still advances to
    // peer_committed_round — that's correct for the "peer is at this
    // height" operational signal — but cert-sync needs the underlying
    // cert data, hence snap.round here. Pre-§4 didn't hit this because
    // K was 4 rounds (the K-window happened to be entirely after
    // peer_committed_round); §4 raised K to 300 rounds, exposing the gap.
    //
    // See follow-up issue: ship recent certs in the snapshot itself so
    // joiners arriving after peer cert-GC (>500 rounds idle) can still
    // reconstruct their K-window.
    return snap.round;
  } catch (err) {
    // Expected on peers that don't have a commit yet (fresh networks),
    // on peers that reject our minRound, or when verification fails.
    // All cases: fall back to cert replay.
    log.info(`Snapshot fast-sync skipped for ${peerId.slice(0, 12)}: ${err.message}`);
    return 0;
  }
}

/**
 * Handle a newly authorized peer — snapshot fast-sync (if possible), cert
 * catch-up for the remaining gap, tx replay, resync Narwhal.
 *
 * Two-phase sync:
 *   Phase 1 (§14 fast-path): pull derived state + 2f+1 acks at a recent
 *     committed round. Cryptographically verified; atomic install. Skips
 *     replaying the entire chain from round 1.
 *   Phase 2 (cert catch-up): pull certificates for rounds the snapshot
 *     doesn't cover (snap_round + 1 → peer's latest). Small gap on a
 *     long-running network; whole chain on a fresh one (when no snapshot
 *     exists yet).
 *
 * Either phase failing is non-fatal — we try both and the joiner ends up
 * as caught up as the available data allows. Correctness is guaranteed
 * by Phase 2 (cert signatures + DAG replay); Phase 1 is a bandwidth/time
 * optimisation layered on top.
 *
 * @param {string} peerId        libp2p peer ID
 * @param {string} tipNodeId     TIP node ID of the peer
 * @param {Object} deps          { syncHandler, snapshotHandler, commitHandler,
 *                                 dag, narwhal, bullshark, nodeId }
 */
// Compares self vs peer committed_round via /tip/sync-status. Failure paths
// SKIP the sync: probe timeouts turned every re-handshake into a production
// stop and the churn compounded (2026-07-10 flip-flap); anti-entropy detects
// and escalates a genuinely-needed sync within one tick anyway.
async function shouldSyncFromPeer(peerId, tipNodeId, { bullshark, queryPeerStatus, dag }) {
  if (typeof queryPeerStatus !== "function") return false;
  try {
    const peerStatus = await queryPeerStatus(peerId);
    if (!peerStatus) {
      log.info(`Peer ${tipNodeId} status probe failed, skipping bootstrap sync, AE will decide`);
      return false;
    }
    const selfCommitted = (bullshark && typeof bullshark.lastCommittedRound === "function")
      ? Number(bullshark.lastCommittedRound() || 0) : 0;
    const peerCommitted = Number(peerStatus.committed_round || 0);
    // Boot race: an unhydrated counter reads 0 while the DAG holds history , a
    // spurious heavy sync here tears down a healthy node. Defer to AE, which
    // compares attested heads instead of this counter.
    if (selfCommitted === 0 && dag && typeof dag.getLatestRound === "function" && dag.getLatestRound() > 0) {
      log.info(`Peer ${tipNodeId}: self counter unhydrated (0) with non-empty DAG , skipping bootstrap sync, AE will decide`);
      return false;
    }
    // Same attested state root: whatever the ordered-round gap says, the state is
    // already here. A gap means "fetch certs" (AE does that), never "fetch state".
    // A node in sync mode cannot advance its ordered round, so the gap alone
    // ordered the same node into snapshots forever (AZ, 15 days).
    const selfRoot = dag && typeof dag.stateRoot === "function" ? String(dag.stateRoot() || "") : "";
    const peerRoot = String(peerStatus.state_merkle_root || "");
    if (selfRoot && peerRoot && selfRoot === peerRoot) {
      log.info(`Peer ${tipNodeId} state root matches ours (${selfRoot.slice(0, 12)}), skipping heavy sync, AE pulls any cert gap`);
      return false;
    }
    // A small lag heals via gossip + the light AE cert-pull; only a gap beyond the
    // tolerance warrants the heavy enterSyncMode (avoids self-suppression on jitter).
    if (peerCommitted - selfCommitted <= CONSENSUS.SYNC_FROM_PEER_TOLERANCE_ROUNDS) {
      log.info(`Peer ${tipNodeId} within tolerance (self=${selfCommitted}, peer=${peerCommitted}) — skipping heavy sync, AE will catch up`);
      return false;
    }
    log.info(`Peer ${tipNodeId} far ahead (self=${selfCommitted}, peer=${peerCommitted}) — running sync`);
    return true;
  } catch (err) {
    log.info(`Peer ${tipNodeId} sync-status query failed (${err.message}), skipping bootstrap sync, AE will decide`);
    return false;
  }
}

async function onPeerAuthorized(peerId, tipNodeId, deps) {
  const { syncHandler, snapshotHandler, commitHandler, dag, narwhal, bullshark, nodeId } = deps;

  if (!(await shouldSyncFromPeer(peerId, tipNodeId, deps))) return;

  // An install already landed: only the cert tail is missing. Re-entering
  // sync mode here threw a finished install away on every reconnect.
  const resumingCatchUp = typeof narwhal.joinState === "function" && narwhal.joinState() === "catching_up";
  if (resumingCatchUp) {
    log.notice(`Peer authorized: ${tipNodeId} — install already landed, pulling the cert tail from ${peerId.slice(0, 12)}...`);
  } else {
    log.notice(`Peer authorized: ${tipNodeId} — bootstrapping from ${peerId.slice(0, 12)}...`);
    // Enter sync mode — suppress all round production until sync + first peer batch
    narwhal.enterSyncMode();
  }

  try {
    // ── Phase 1: cert pull from what we hold. One cheap request; a snapshot only
    // when the peer no longer has our tail (snapshot_required below). A restart
    // used to re-download 45MB although the peer still held the missing rounds.
    // Under the deterministic commit rule the last two rounds we stored are asked for again: other
    // nodes' certificates of them often came after we stopped, and an anchor whose history names one
    // would wait for it. (Before that rule the replay below has to start after what we hold.)
    const dagTail = typeof dag.getLatestRound === "function" ? Number(dag.getLatestRound() || 0) : 0;
    const lookBack = !resumingCatchUp && activeAtRound(bullshark.orderingBaseRound?.()) ? 2 : 0;
    const fromRound = dagTail > 0 ? Math.max(1, dagTail + 1 - lookBack) : undefined;
    let result = await syncWithRetry(peerId, syncHandler, { fromRound });
    let snapRound = 0;
    let effectiveSnapRound = 0;

    // #45: peer GC'd past our requested round → cert sync returned an
    // empty payload with snapshotRequired=true. Without this branch the
    // bootstrap path would silently fall through to exitSyncMode at
    // peerLatestRound with no certs in the local DAG, leaving the joiner
    // unable to walk parent refs at the new round — a recipe for halt
    // or fork. Fires when Phase 1 (snapshot) was skipped (no
    // snapshotHandler / no qualifying commit) or when the peer GC'd
    // between Phase 1 and Phase 2.
    //
    // Mirrors the consumer at anti-entropy.js — a single shared signal
    // for "give up on cert sync from this peer, fall back to snapshot."
    if (result.snapshotRequired) {
      if (resumingCatchUp) {
        log.warn(`Sync: peer ${peerId.slice(0, 12)} no longer holds our cert tail (earliest=${result.earliestAvailableRound || "?"}); staying catching_up, AE will use the snapshot source`);
        return;
      }
      log.warn(
        `Sync: peer ${peerId.slice(0, 12)} signals snapshot_required ` +
        `(earliest=${result.earliestAvailableRound || "?"}); snapshot fast-sync`
      );
      const retrySnapRound = await tryFastSyncSnapshot(peerId, nodeId, { snapshotHandler, bullshark });
      if (retrySnapRound > 0) {
        snapRound = retrySnapRound;
        effectiveSnapRound = retrySnapRound;
        // The snapshot's round is its last COMMIT; its certs run to the tail we
        // installed, which is what the DAG reports.
        const tailAfterInstall = typeof dag.getLatestRound === "function" ? Number(dag.getLatestRound() || 0) : 0;
        result = await syncWithRetry(peerId, syncHandler, { fromRound: Math.max(retrySnapRound + 1, tailAfterInstall + 1) });
        // If the retry ALSO comes back snapshot_required, the peer is
        // GC-ing faster than we can sync. Don't recurse; let
        // anti-entropy or another peer's onPeerAuthorized try later.
        if (result.snapshotRequired) {
          log.warn(`Sync: snapshot retry still GC'd by peer ${peerId.slice(0, 12)} — staying in sync mode`);
          return;
        }
      } else {
        // Snapshot fallback also failed — give up on this peer rather
        // than exit sync mode with empty state. Anti-entropy or another
        // peer's onPeerAuthorized retries.
        log.warn(`Sync: snapshot fallback failed for peer ${peerId.slice(0, 12)} — staying in sync mode`);
        return;
      }
    }

    if (result.imported > 0) {
      log.info(`Synced ${result.imported} certificates from peer (rounds ${result.fromRound}-${result.toRound})`);

      // A snapshot install in flight prunes whatever is applied meanwhile and sets the frontier
      // itself; its resume commits these rounds in order.
      if (typeof bullshark.orderingPaused === "function" && bullshark.orderingPaused()) {
        log.info(`Sync: snapshot install in flight, rounds ${result.fromRound}-${result.toRound} are left to its resume`);
      } else if (activeAtRound(result.toRound) && typeof bullshark.driveCommit === "function") {
        // Under the deterministic commit rule synced certificates commit only
        // through the rule, anchor by anchor, as on every other node. A
        // round-by-round replay would apply them outside the committed order.
        bullshark.driveCommit(result.toRound);
      } else {
        const committed = replaySyncedTxs(dag, commitHandler, result.fromRound, result.toRound);
        if (committed > 0) log.info(`Replayed ${committed} transactions from synced certificates`);

        // Mark synced certificates as ordered so Bullshark doesn't re-commit their txs
        bullshark.markOrderedUpTo(result.toRound);
      }
    }

    // Promotion to ready is owned by the catch-up flow now: the snapshot
    // install fired narwhal.markSnapshotInstalled (syncing → catching_up),
    // cert-sync above filled the tail, and the next anti-entropy tick
    // confirms our state_merkle_root matches an authorized peer's root
    // before calling narwhal.markCaughtUp (catching_up → ready). Peers
    // that never went through snapshot install (already ready, or failed
    // sync entirely) keep their existing state — no transition fires.
    //
    // Fallback: if narwhal is still in syncing here (cert-only path, no snapshot
    // install), promote to ready ONLY when our committed STATE actually matches
    // the peer's. Cert-sync advances the round COUNTER but a node that needed a
    // snapshot it never installed has genesis/empty state while its counter sits
    // at the frontier , promoting it would go live with wrong/empty state. Gate
    // on the state root; if it diverges (or we can't confirm it), stay syncing
    // and let anti-entropy trigger a snapshot resync. A node without matching
    // state must NEVER be ready.
    if (typeof narwhal.joinState === "function" && narwhal.joinState() === "syncing") {
      const selfRoot = (() => { try { return dag.getLatestCommit?.()?.state_merkle_root || ""; } catch { return ""; } })();
      const committed = typeof bullshark.lastCommittedRound === "function" ? Number(bullshark.lastCommittedRound() || 0) : 0;
      const liveRoot = (() => { try { return String(dag.stateRoot?.() || ""); } catch { return ""; } })();
      let peerRoot = null;   // null = could not confirm the peer's root
      let held = false;      // the peer had our state at our round: we are behind it, not different
      let left = 0;          // rounds the peer is ahead
      if (typeof deps.queryPeerStatus === "function") {
        try {
          const st = await deps.queryPeerStatus(peerId, { atRound: committed });
          if (st) {
            peerRoot = st.state_merkle_root || st.stateMerkleRoot || "";
            held = peerHoldsOurHistory(st, committed, liveRoot, bullshark.orderingBaseRound?.());
            left = Number(st.committed_round || 0) - committed;
          }
        } catch { /* leave null → don't promote */ }
      }
      // Promote only on a CONFIRMED state-root match. Both-genesis matches (fresh
      // bootstrap); genesis-vs-established does not (counter caught up, state never
      // installed). Can't confirm: stay syncing, AE triggers the resync.
      if (peerRoot !== null && (selfRoot === peerRoot || (held && withinCatchUpTolerance(left)))) {
        const reported = result.peerLatestRound || effectiveSnapRound || 0;
        // From the activation the node rejoins at the rounds it imported and checked: a peer's
        // reported round past its stored certificates would leave it waiting for parents there.
        const targetRound = activeAtRound(reported + 1)
          ? Math.max(result.toRound || 0, effectiveSnapRound || 0)
          : reported;
        narwhal.exitSyncMode(targetRound);
      } else if (held) {
        log.info(`Sync: ${peerId.slice(0, 12)} had our state at round ${committed} and is ${left} rounds ahead, staying in syncing for the rest of its certificates`);
      } else {
        log.warn(
          `Sync: cert-synced from ${peerId.slice(0, 12)} but state ${peerRoot === null ? "unconfirmed" : "diverges"} ` +
          `(self=${(selfRoot || "∅").slice(0, 12)} peer=${(peerRoot == null ? "?" : (peerRoot || "∅")).slice(0, 12)}) , ` +
          `staying in syncing, snapshot resync will run (a node without matching state must not go ready)`
        );
      }
    }
  } catch (err) {
    log.warn(`Sync from peer ${peerId.slice(0, 12)} failed: ${err.message}`);
  }
}

module.exports = { syncWithRetry, replaySyncedTxs, anchorTimestampFor, tryFastSyncSnapshot, shouldSyncFromPeer, onPeerAuthorized };
