/**
 * @file @tip-protocol/node/src/sync/snapshot-handler.js
 * @description §14 state-snapshot sync protocol — /tip/state-snapshot/1.0.0
 *
 * Lets new joiners catch up to a recent committed round in O(state size)
 * instead of O(full chain history). Builds on Part 1's commit-row
 * cryptography (state_merkle_root + txs_merkle_root + 2f+1 ack
 * signatures) — the joiner cryptographically verifies the snapshot it
 * received before installing any state.
 *
 * Stream framing:
 *   Each message is written as a 4-byte big-endian length prefix
 *   followed by its protobuf body. One libp2p stream carries:
 *     SnapshotHeader → SnapshotStateRow* → SnapshotEnd
 *
 * Verification (client side):
 *   1. Recompute state_merkle_root from received state rows → must
 *      match header's state_merkle_root. (Mirror of what the peer
 *      computed on their side via computeStateMerkleRoot.)
 *   2. Build node_id → public_key map from received `nodes` rows, then
 *      verify each ack_signature over `"ack:${anchor_batch_hash}:${signer}"`.
 *      Count valid signatures from committee members → must be ≥ quorum(2f+1).
 *   3. Sanity: row_count in SnapshotEnd matches rows received.
 *
 * Install (after successful verification): write all state rows via the
 * respective dag.save* methods + dag.saveCommit(header), all inside
 * dag.runInTransaction so the snapshot is atomic — either every row
 * lands or the whole commit rolls back.
 *
 * Trust model note:
 *   For MVP, signature verification uses public keys FROM THE INCOMING
 *   SNAPSHOT's nodes table. A malicious snapshot could invent nodes +
 *   matching private keys — we catch this later because the genesis
 *   founding_nodes + genesis_ring_keys MUST be present in the snapshot
 *   (joiner verifies against its own genesis). Full "walk committee
 *   from genesis through every commit's ack_signer_ids" chain-of-trust
 *   verification is deferred; see issues.md §14 hardening.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const { mldsaVerify, canonicalJson, shake256 } = require("../../../shared/crypto");
const {
  TX_TYPES, SNAPSHOT_DOWNLOAD, SNAPSHOT_REQUEST, SNAPSHOT_SERVE,
  SNAPSHOT_FRAME_KIND, SNAPSHOT_INSTALL_MARKER_KEY, REPLAY_DUE_META_KEY, SNAPSHOT_INSTALL_BATCH_ROWS, BATCH_TIME_MAX_AHEAD_MS,
} = require("../../../shared/constants");
const { NETWORK } = require("../../../shared/protocol-constants");
const { nowMs } = require("../../../shared/time");
const { parsePeerJson } = require("../lib/record-shape");
const { computeQuorum } = require("../consensus/certificate");
const { computeStateMerkleRoot, computeStateMerkleRootPerTable, createStateRootBuilder } = require("../consensus/state-root");
const { canonicalPk } = require("../dag");
const {
  createTxsFullRootBuilder,
  createCommitsFullRootBuilder,
  createRotationsFullRootBuilder,
  createCertsFullRootBuilder,
  canonTx,
  canonCommit,
  canonRotation,
  canonCert,
} = require("./snapshot-roots");
const { CONSENSUS } = require("../../../shared/protocol-constants");
const { getGenesisPayload } = require("../genesis");
const { resetTakeovers } = require("../services/url-takeovers");
const { resetRegisteredAgain } = require("../services/registered-again");
const { encode, decode, bytesToHex, hexToBytes, bytesToUtf8 } = require("../network/proto");
const { frame: _frame, streamFrames } = require("../network/framing");
const { getLogger } = require("../logger");

const log = getLogger("tip.snapshot");

const K = SNAPSHOT_FRAME_KIND;
const PHASES = [K.STATE, K.TX, K.COMMIT, K.ROTATION, K.CERT, K.RP];   // in the order they are served

// Prefix each frame body with its 1-byte kind tag so the receiver routes frames
// as they stream; doubles as a format discriminator (raw protobuf never starts
// with a kind value), so a version-mixed pair fails cleanly.
function _frameKind(kind, body) {
  return _frame(Buffer.concat([Buffer.from([kind]), body]));
}

// Genesis-defined protocol id for the state-snapshot protocol.
// Safe at module load: PC.init() runs before any application module
// is required (see node/src/index.js boot order).
const SNAPSHOT_PROTOCOL = NETWORK.SNAPSHOT_PROTOCOL;

/**
 * Create the snapshot handler.
 *
 * @param {Object} options
 * @param {Object}   options.dag               DAG facade
 * @param {Object}   options.network           libp2p network node
 * @param {Function} options.isAuthorizedPeer  (peerIdString) => boolean
 * @returns {Object}
 */
function createSnapshotHandler({ dag, network, isAuthorizedPeer = () => false, bullshark = null, narwhal = null, onSnapshotInstalled = null, verifyCert = null, admitCert = null }) {
  // Snapshot tail certificates pass the same check as gossip (cert-gate.js).
  // Their phase root comes from the serving peer itself, so it proves the
  // stream arrived whole, not that the certificates are genuine.
  if (typeof verifyCert !== "function") {
    log.warn("Snapshot: no certificate check wired; tail certificates are stored unchecked (test harness only)");
  }
  // §4 + #34: counters surfaced via stats() for /metrics.
  // chain_walk_failures increments every time _verifyRotationChain throws —
  // either rotations_full_root mismatch or any of the chain-of-trust
  // rejection paths (genesis mismatch, broken sigs, gap, etc.).
  // Operators rate(...[5m]) this metric to detect a peer serving forged
  // snapshots, or a peer running an incompatible chain.
  const _metrics = {
    chain_walk_failures: 0,
    certs_rejected: 0,
  };

  // At the end of the marker once the install writes what the state root does not cover (records, commits,
  // rotations, this node's last applied anchor): from there a right root proves nothing, and only a whole
  // install ends it.
  const FINAL = ":final";
  const _unfinished = () => String((typeof dag.getConsensusMeta === "function" && dag.getConsensusMeta(SNAPSHOT_INSTALL_MARKER_KEY)) || "").endsWith(FINAL);

  // ── Install-once guard ───────────────────────────────────────────────────
  // When a node resumes after a long pause it reconnects to all peers
  // simultaneously. Each reconnection triggers onPeerAuthorized → peer-sync
  // → requestSnapshotFromPeer in parallel. Without this guard all N snapshots
  // install concurrently and the last DB write wins — which may have a
  // different tx count, corrupting state_merkle_root and causing permanent
  // AE divergence. The guard makes installs first-wins within one sync cycle;
  // resetInstallState() is called by anti-entropy whenever enterSyncMode()
  // fires so the guard resets for the next needed resync.
  let _snapInstalled = false;
  let _snapInstallInProgress = false;
  let _installGen = 0;            // owner of the running install; a superseded call leaves its state alone
  let _installOpening = false;    // request sent, no header yet: the only phase a call can wedge in
  let _orderingHeld = false;      // marker armed over a mixed state: commit nothing on it until it resolves
  // Set to true only during the synchronous DB-write phase of _installSnapshot
  // (dag.clearCanonicalState + row rebuild inside runInTransaction). Separate
  // from _snapInstallInProgress so majority peers with stable canonical state
  // can serve multiple minority nodes concurrently (ISSUE_47 Option C).
  let _snapServing = false;

  // Bound concurrent snapshot serves. A far-behind joiner's snapshot is heavy to
  // build (full-table materialization + thousands of framed rows); serving
  // several at once starves this node's own consensus loop (the rejoin-halt root
  // cause). Excess joiners are declined and pick another helper.
  let _activeServes = 0;
  const _activeServeStreams = new Map();  // remotePeer → live serve stream (stale-serve replacement)
  const _certPins = new Map();            // remotePeer → { fromRound, since }: certs this joiner still needs
  const _draining = new Map();            // remotePeer → until ms: "sent", tail still in flight to the joiner
  let _lastInstallSource = null;          // libp2p peer the last successful install came from
  let _installFlagSince = 0;              // when _snapInstallInProgress was last set or last saw progress
  const MAX_CONCURRENT_SERVES = 1;

  // Live install progress for operators to poll (surfaced via stats()). null
  // when idle; during an install: { phase, installed, total, bytes }.
  let _installProgress = null;

  // A new sync cycle may install again, but a running install stays exclusive: a second one
  // would replace its bulk buffers and resume commits under it.
  function resetInstallState() {
    _snapInstalled = false;
    if (_snapInstallInProgress) return;
    _snapServing = false;
    _installProgress = null;
  }

  function _clearWedgedInstall() {
    _installGen++;
    _snapInstallInProgress = false;
    _installOpening = false;
    resetInstallState();
    // The wedged call never reaches its finally; nothing landed in it, so only a held marker keeps ordering paused.
    _resumeOrderingUnlessHeld();
  }

  function _resumeOrderingUnlessHeld() {
    if (_orderingHeld || !bullshark || typeof bullshark.orderingPaused !== "function" || !bullshark.orderingPaused()) return;
    bullshark.resumeOrdering(dag.getLatestRound());
  }

  // Commits on a partly installed state would carry its root into new commit rows, which the
  // stale-marker check then takes for attestation.
  function _holdOrdering() {
    _orderingHeld = true;
    if (bullshark && typeof bullshark.pauseOrdering === "function") bullshark.pauseOrdering();
  }

  function _releaseHeldOrdering() {
    if (!_orderingHeld) return;
    _orderingHeld = false;
    _resumeOrderingUnlessHeld();
  }

  // #132 boot recovery: a crash mid-install reboots with MIXED state and the
  // marker still in_progress; going ready on it would fork, so force syncing.
  // State is KEPT and the marker LEFT SET, cleared only by a verified install
  // or by resolveStaleInstallMarker. Returns true if recovery was signalled.
  async function recoverInterruptedInstall() {
    let marker = null;
    try { marker = typeof dag.getConsensusMeta === "function" ? dag.getConsensusMeta(SNAPSHOT_INSTALL_MARKER_KEY) : null; }
    catch { return false; }
    if (!marker || !String(marker).startsWith("in_progress")) return false;
    // Keep the mixed state: it stays behind the syncing gate until a verified
    // install clears the marker, and keeping entity_keys/nodes is what lets
    // this node authorize the peers it must now resync from.
    log.warn(
      `Snapshot: interrupted install detected (marker=${marker}) , keeping state; ` +
      `node stays in syncing, commits nothing and reconciles on the next install`
    );
    resetInstallState();
    _holdOrdering();
    return true;
  }

  // Clears a stale in_progress marker without a re-install iff the state root
  // reproduces our own attested commit (the same 2f+1 anchor as install go-live);
  // kept-state nodes otherwise wedge in syncing forever (2-of-3 halted 2026-07-10).
  // Returns "cleared"|"none"|"installing"|"no_commit"|"inconsistent"; callers must
  // treat "inconsistent" as the resync-now signal, not just retry.
  async function resolveStaleInstallMarker() {
    if (_snapInstallInProgress) {
      // A hung open never arms the stall timer; past the header the stream's stall timer and the
      // local finalize own the time, so a slow finalize is not a wedge.
      if (_installOpening && nowMs() - _installFlagSince > 2 * SNAPSHOT_DOWNLOAD.STALL_MS) {
        log.warn(`Snapshot: install flag wedged for ${Math.round((nowMs() - _installFlagSince) / 1000)}s with no progress, resetting`);
        _clearWedgedInstall();
      } else {
        return "installing";
      }
    }
    let marker = null;
    try { marker = typeof dag.getConsensusMeta === "function" ? dag.getConsensusMeta(SNAPSHOT_INSTALL_MARKER_KEY) : null; }
    catch { return "none"; }
    if (!marker || !String(marker).startsWith("in_progress")) { _releaseHeldOrdering(); return "none"; }
    const latest = typeof dag.getLatestCommit === "function" ? dag.getLatestCommit() : null;
    if (!latest || !latest.state_merkle_root) return "no_commit";
    if (_unfinished()) {
      log.warn("Snapshot: stale marker NOT resolvable , the install stopped while it replaced this node's own rows (resync required)");
      return "inconsistent";
    }
    const selfRoot = computeStateMerkleRoot(dag);
    if (selfRoot !== latest.state_merkle_root) {
      log.warn(
        `Snapshot: stale marker NOT resolvable , state root ${selfRoot.slice(0, 12)}... != ` +
        `attested commit ${latest.round} root ${String(latest.state_merkle_root).slice(0, 12)}... (resync required)`
      );
      return "inconsistent";
    }
    dag.setConsensusMeta(SNAPSHOT_INSTALL_MARKER_KEY, "");
    if (typeof dag.flushState === "function") await dag.flushState();
    log.notice(
      `Snapshot: stale install marker cleared , state root matches attested commit ${latest.round} ` +
      `(${selfRoot.slice(0, 12)}...), no re-install needed`
    );
    _releaseHeldOrdering();
    return "cleared";
  }

  // ── #49 full-history frame helpers ───────────────────────────────────────
  // Shared by sender (tx + commit phases) and receiver (tx + commit phases).
  // The state phase has a different shape (each row carries `table`) and
  // doesn't share these — see Phase A in both directions for that.

  /**
   * Sender helper: hash one canonical-JSON row into the full-root builder
   * and return the wire-framed encoded body. Used inside the streaming
   * generator for SnapshotTxRow and SnapshotCommitRow.
   */
  function _frameFullHistoryRow(kind, frameType, canonical, rootBuilder) {
    rootBuilder.addRow(canonical);
    return _frameKind(kind, encode(frameType, {
      canonicalJson: Buffer.from(canonical, "utf8"),
    }));
  }

  // Emit a phase-boundary trailer (#132) so the receiver verifies each phase's
  // integrity root the moment the phase ends, before the next phase installs.
  function _framePhaseEnd(kind, count, rootHex) {
    return _frameKind(K.PHASE_END, encode("SnapshotPhaseEnd", {
      kind,
      count,
      root: rootHex ? hexToBytes(rootHex) : Buffer.alloc(0),
    }));
  }

  /**
   * Receiver helper (#132 streaming): decode one full-history frame body,
   * verify the canonical bytes are present, hash into the full-root builder,
   * and JSON-parse the row. Throws with a clear label if malformed.
   */
  function _decodeFullRow(frameBody, frameType, rootBuilder, label) {
    const row = decode(frameType, frameBody);
    if (!row.canonicalJson) throw new Error(`malformed ${frameType}`);
    const canonical = bytesToUtf8(row.canonicalJson);
    rootBuilder.addRow(canonical);
    try { return parsePeerJson(canonical); }
    catch (err) { throw new Error(`${label} canonical_json parse failed: ${err.message}`); }
  }

  // ── Server: handle incoming snapshot request ────────────────────────────
  async function registerProtocol() {
    if (!network || !network.node) {
      log.warn("No network node — snapshot protocol not registered");
      return;
    }

    await network.handle(SNAPSHOT_PROTOCOL, async ({ stream, connection }) => {
      const remotePeer = connection?.remotePeer?.toString() || "unknown";
      try {
        if (!isAuthorizedPeer(remotePeer)) {
          log.warn(`Snapshot: rejected request from unauthorized peer ${remotePeer}`);
          try { stream.close(); } catch { /* ignore */ }
          return;
        }
        await _handleIncomingSnapshot(stream, remotePeer);
      } catch (err) {
        log.error(`Snapshot handler error from ${remotePeer}: ${err.message}`);
        try { stream.close(); } catch { /* ignore */ }
      }
    });

    log.info(`Snapshot protocol registered: ${SNAPSHOT_PROTOCOL}`);
  }

  async function _handleIncomingSnapshot(stream, remotePeer) {
    // A 0-byte body is proto3's all-defaults message ("send your latest"), so a
    // falsy read is an empty request, not an error; rejecting it stalled joiners.
    const request = (await _readOneMessage(stream, "SnapshotRequest")) || {};

    const minRound = Number(request.minRound || 0);

    // ISSUE_47 Option C: decline to serve only while _snapServing is true — i.e.,
    // while our own install is mutating canonical state (upserts + reconcile).
    // That is the only window where iterateCanonicalState() returns mixed
    // data. _snapInstallInProgress (client receive-path flag) is NOT checked
    // here so stable majority peers can serve multiple minority nodes concurrently even
    // if they themselves installed a snapshot in a prior recovery cycle.
    // Nor by one that stopped half way: its marker is still there.
    if (_snapServing || (typeof dag.getConsensusMeta === "function" && String(dag.getConsensusMeta(SNAPSHOT_INSTALL_MARKER_KEY) || "").startsWith("in_progress"))) {
      const errHeader = encode("SnapshotHeader", _emptyHeader("snapshot install in progress — try another peer"));
      await stream.sink([_frameKind(K.HEADER, errHeader)]);
      log.info(`Snapshot: declined ${remotePeer} — local snapshot install in progress`);
      return;
    }

    if (_activeServes >= MAX_CONCURRENT_SERVES) {
      // A re-request from the peer holding the slot means its previous download
      // was abandoned: reap it now so the retry lands instead of bouncing off
      // its own ghost until the stall timeout (self-DoS loop, 2026-07-10).
      const staleServe = _activeServeStreams.get(remotePeer);
      if (staleServe) {
        _abortStream(staleServe, new Error("superseded by a new snapshot request from the same peer"));
        _activeServeStreams.delete(remotePeer);
        log.warn(`Snapshot: aborted stale serve for ${remotePeer} , superseded by its new request`);
      }
      const errHeader = encode("SnapshotHeader", _emptyHeader("serve capacity reached, try another peer"));
      await stream.sink([_frameKind(K.HEADER, errHeader)]);
      log.info(`Snapshot: declined ${remotePeer}: ${_activeServes} serve(s) already active`);
      return;
    }

    const latest = dag.getLatestCommit ? dag.getLatestCommit() : null;

    if (!latest || latest.round < minRound) {
      // Peer has no commit at or after the joiner's min_round — reply with
      // an error header so the joiner can pick a different peer instead of
      // hanging on a silent close.
      const errHeader = encode("SnapshotHeader", _emptyHeader(
        `no commit at or after round ${minRound} (latest=${latest?.round || 0})`
      ));
      await stream.sink([_frameKind(K.HEADER, errHeader)]);
      log.info(`Snapshot: declined ${remotePeer} — latest=${latest?.round || 0}, requested=${minRound}`);
      return;
    }

    // Need the anchor cert's batch_hash so the joiner can reconstruct the
    // payload each ack signed: "ack:${batch_hash}:${signer}".
    //
    // #50: prefer the value stored directly on the commit row (every
    // commit written by post-#50 nodes has it). This makes serving
    // independent of cert GC — idle federations whose latest commit
    // drifts past gc_depth rounds can still serve snapshots because
    // the value is in the row, not behind a cert lookup.
    //
    // Fallback to cert lookup for rows written by pre-#50 nodes whose
    // anchor_batch_hash column is null. Those rows still work as long
    // as cert GC hasn't run yet (typical for fresh federations); once
    // GC runs, the lookup returns null and serving will fail with the
    // correct error rather than silently bypass the verification step.
    let anchorBatchHash = latest.anchor_batch_hash || "";
    if (!anchorBatchHash) {
      try {
        const anchorCert = dag.getCertificate(latest.anchor_cert_hash);
        anchorBatchHash = anchorCert?.batch?.hash || "";
      } catch (err) {
        log.warn(`Snapshot: failed to read anchor cert ${latest.anchor_cert_hash.slice(0, 16)}: ${err.message}`);
      }
    }

    // Peer's bullshark.lastCommittedRound at serve time. Falls back to
    // the latest commit's round when bullshark isn't wired (legacy
    // tests / out-of-process callers). Joiner uses this to advance its
    // OWN bullshark counter past the snapshot anchor when the network
    // has been idle since the last tx-bearing commit.
    const peerCommittedRound = (bullshark && typeof bullshark.lastCommittedRound === "function")
      ? Number(bullshark.lastCommittedRound() || 0)
      : Number(latest.round || 0);

    // Peer's bullshark consensusIndex at serve time. Joiner adopts this
    // so all in-sync nodes show the same network-wide anchor count
    // (Cosmos/Sui/Aptos pattern), instead of each node tracking its own
    // local-since-restart counter. Falls back to the latest commit
    // row's consensus_index for legacy tests without a wired bullshark.
    const peerConsensusIndex = (bullshark && typeof bullshark.stats === "function")
      ? Number((bullshark.stats() || {}).consensusIndex || 0)
      : Number(latest.consensus_index || 0);
    const peerLastAnchorTs = (bullshark && typeof bullshark.detLastAnchorTime === "function")
      ? Number(bullshark.detLastAnchorTime() || 0)
      : 0;

    // History is cut at the header: txs and commits added while the stream is in flight would put
    // the joiner's history ahead of its state, and its catch-up then skips those anchors.
    const txIdsAtCut = dag.transactionIdSet();

    // Total rows for the joiner's install % (display-only, never hashed/signed);
    // the tiny commit/rotation/rp phases are absorbed by the receiver's 100% cap.
    let _snapTotalRows = 0;
    for (const _r of dag.iterateCanonicalState({ rawTransfer: true })) _snapTotalRows++;
    if (typeof dag.transactionCount === "function") _snapTotalRows += dag.transactionCount();
    if (typeof dag.certificateCount === "function") _snapTotalRows += dag.certificateCount();

    const headerBuf = encode("SnapshotHeader", {
      round: latest.round,
      totalRows: _snapTotalRows,
      anchorCertHash: hexToBytes(latest.anchor_cert_hash),
      leaderNodeId: latest.leader_node_id,
      committee: latest.committee || [],
      supportCount: latest.support_count,
      consensusIndex: latest.consensus_index,
      committedAt: latest.committed_at,
      stateMerkleRoot: hexToBytes(latest.state_merkle_root),
      txsMerkleRoot: hexToBytes(latest.txs_merkle_root),
      ackSignerIds: latest.ack_signer_ids || [],
      ackSignatures: (latest.ack_signatures || []).map(hexToBytes),
      anchorBatchHash: hexToBytes(anchorBatchHash),
      error: "",
      peerCommittedRound,
      peerConsensusIndex,
      ...(peerLastAnchorTs > 0 ? { peerLastAnchorTs } : {}),
      // BFT-Time fields — joiner needs `ack_signed_ats` to reconstruct each
      // ack's signed payload (`ack:${batch_hash}:${signer}:${signed_at}`).
      // `cert_timestamp` is the canonical consensus wall-clock for this
      // anchor (median of acks.signed_at).
      ackSignedAts: latest.ack_signed_ats || [],
      certTimestamp: latest.cert_timestamp || 0,
    });

    // Stream header + state rows + tx rows + commit rows + end marker in a
    // single sink call. Async generator yields frames as they're produced so
    // libp2p flushes incrementally (no full-state materialisation on the
    // sender). The two #49 full-history roots are stream-computed while
    // emitting rows and shipped in SnapshotEnd — single pass over each table.
    let _servedBytes = 0;
    const _serveStartedAt = nowMs();
    let stateRowsSent = 0;
    let txRowsSent = 0;
    let commitRowsSent = 0;
    let rotationRowsSent = 0;
    let certRowsSent = 0;
    let rpRowsSent = 0;
    let txsFullRoot = "";
    let commitsFullRoot = "";
    let rotationsFullRoot = "";
    let certsFullRoot = "";

    // §69 + #75: cert range to ship — enough recent certs that the joiner
    // can resume Bullshark anchor processing without waiting for cert
    // sync. Under the rotation-period model, runtime committee comes
    // from committee_history (also shipped by snapshot), so the cert
    // window doesn't need to span a full K-round proven check anymore.
    // Ship every cert within GC_DEPTH so the receiver can BFS any anchor
    // in the window without hitting missing-hash deferred-commit loops.
    // A prior narrower window (205 rounds < GC_DEPTH 500) left rounds
    // [R-500, R-205] absent from the snapshot; post-install BFS walked into
    // that gap and triggered deferred-commit/forced-partial-commit divergence.
    const certFromRound = Math.max(1, peerCommittedRound - (CONSENSUS.GC_DEPTH || 500));
    const certToRound = peerCommittedRound;
    _certPins.set(remotePeer, { fromRound: certToRound + 1, since: nowMs() });   // GC keeps the joiner's catch-up range
    _activeServes++;
    _activeServeStreams.set(remotePeer, stream);
    // Serve-side stall guard (mirrors the client's): an abandoned stream leaves
    // sink() blocked forever holding the single serve slot, declining all later
    // requests with "serve capacity reached" (node3 rejoin incident, 2026-07-08).
    let _serveStalled = false;
    let _serveStallTimer = null;
    // Aborting a stream whose connection already died need not settle a pending
    // sink()/closeWrite(), so the serve races this too (slot held 2 days, 2026-09-28).
    let _giveUp;
    const _abandoned = new Promise((_, reject) => { _giveUp = reject; });
    _abandoned.catch(() => {});
    const _abandon = (reason) => {
      _serveStalled = true;
      const err = new Error(reason);
      _abortStream(stream, err);
      _giveUp(err);
    };
    const _armServeStall = () => {
      if (_serveStalled) return;
      if (_serveStallTimer) clearTimeout(_serveStallTimer);
      _serveStallTimer = setTimeout(() => _abandon("snapshot serve stalled , joiner stopped reading"), SNAPSHOT_DOWNLOAD.STALL_MS);
      _serveStallTimer.unref?.();
    };
    const _serveDeadline = setTimeout(() => _abandon("snapshot serve exceeded its deadline"), SNAPSHOT_SERVE.MAX_MS);
    _serveDeadline.unref?.();
    _armServeStall();
    try {
      const _countBytes = async function* (gen) {
        for await (const buf of gen) { _servedBytes += buf.length; _armServeStall(); yield buf; }
      };
      await Promise.race([stream.sink(_countBytes((async function* () {
        // Yield to the event loop every ~256 framed rows so heartbeats / IO keep
        // firing during a large serve; without it the row flood starves the loop.
        let _yielded = 0;
        const _breathe = async () => { if ((++_yielded & 255) === 0) await new Promise((r) => setImmediate(r)); };
        yield _frameKind(K.HEADER, headerBuf);

        // Phase A: derived state (existing — covered by state_merkle_root).
        // contentRaw rows (#132) ship the RAW content row; the receiver
        // re-derives the root via computeStateMerkleRoot after install so the
        // ack-signed state_merkle_root verifies.
        for (const { table, row } of dag.iterateCanonicalState({ rawTransfer: true })) {
          const rowBuf = encode("SnapshotStateRow", {
            table,
            canonicalJson: Buffer.from(canonicalJson(row), "utf8"),
          });
          yield _frameKind(K.STATE, rowBuf);
          stateRowsSent++;
          await _breathe();
        }
        yield _framePhaseEnd(K.STATE, stateRowsSent, latest.state_merkle_root);

        // Phase B: full transactions table (#49). Source has every tx ever
        // (no GC). canonicalJson(canonTx(tx)) is the byte form both sides
        // hash and store in SnapshotTxRow.canonical_json.
        const txRoot = createTxsFullRootBuilder();
        for (const tx of dag.iterateAllTransactions()) {
          if (!txIdsAtCut.has(tx.tx_id)) continue;
          yield _frameFullHistoryRow(K.TX, "SnapshotTxRow", canonicalJson(canonTx(tx)), txRoot);
          txRowsSent++;
          await _breathe();
        }
        txsFullRoot = txRoot.finalize();
        yield _framePhaseEnd(K.TX, txRowsSent, txsFullRoot);

        // Phase C: commits history below the header round (#49). Latest already
        // rides in SnapshotHeader — including it twice would double-count
        // in the receiver's commits table and break the install.
        const commitRoot = createCommitsFullRootBuilder();
        for (const c of dag.iterateAllCommitsExcept(latest.round)) {
          if (c.round > latest.round) continue;   // past the cut, see txIdsAtCut
          yield _frameFullHistoryRow(K.COMMIT, "SnapshotCommitRow", canonicalJson(canonCommit(c)), commitRoot);
          commitRowsSent++;
          await _breathe();
        }
        commitsFullRoot = commitRoot.finalize();
        yield _framePhaseEnd(K.COMMIT, commitRowsSent, commitsFullRoot);

        // Phase D: committee_history rotations (§4 + #34). Every rotation
        // since genesis, in rotation_number order. The joiner walks this
        // chain forward, anchored at the LOCAL genesis committee, and
        // verifies each transition's sigs against the previously-trusted
        // committee.
        const rotationRoot = createRotationsFullRootBuilder();
        if (typeof dag.getRotationsFromGenesis === "function") {
          for (const r of dag.getRotationsFromGenesis()) {
            yield _frameFullHistoryRow(K.ROTATION, "SnapshotCommitteeRotationRow",
              canonicalJson(canonRotation(r)), rotationRoot);
            rotationRowsSent++;
          }
        }
        rotationsFullRoot = rotationRoot.finalize();
        yield _framePhaseEnd(K.ROTATION, rotationRowsSent, rotationsFullRoot);

        // Phase E: recent certificates (§69). Bounded range
        // [peer_committed - K - horizon, peer_committed] so the joiner's
        // K-window for any round it produces at next is fully populated.
        // Without this, joiner's getActiveCommittee derives a smaller
        // producer set than full-history nodes for the K rounds after
        // snapshot install → quorum-asymmetry halt (live fingerprint
        // 2026-05-02 — see peer-sync.js fix that addressed the related
        // sync-from-snap_round+1 gap).
        const certRoot = createCertsFullRootBuilder();
        if (typeof dag.iterateCertsByRoundRange === "function") {
          for (const cert of dag.iterateCertsByRoundRange(certFromRound, certToRound)) {
            yield _frameFullHistoryRow(K.CERT, "SnapshotCertRow",
              canonicalJson(canonCert(cert)), certRoot);
            certRowsSent++;
            await _breathe();
          }
        }
        certsFullRoot = certRoot.finalize();
        yield _framePhaseEnd(K.CERT, certRowsSent, certsFullRoot);

        // Phase F: rotation_participation (#75). Streamed as SnapshotStateRow
        // with `table="rotation_participation"` so the existing wire format
        // is reused — but these rows are intentionally NOT included in
        // state_merkle_root (RP is real-time counter state that flickers
        // between commits; including it would cause spurious divergence
        // warnings between honest peers). They install via the same
        // `setRotationParticipation` setter the source uses for snapshot
        // recovery. Source's RP for the rotations it still has (after
        // bullshark's pruneRotationParticipationBefore at boundary) is
        // shipped wholesale; joiner wipes its local rows for those
        // rotations first, then installs. RP has no integrity root (empty
        // trailer root); its rows aren't in any merkle.
        if (typeof dag.iterateRotationParticipationForSnapshot === "function") {
          for (const r of dag.iterateRotationParticipationForSnapshot()) {
            const rowBuf = encode("SnapshotStateRow", {
              table: "rotation_participation",
              canonicalJson: Buffer.from(canonicalJson(r), "utf8"),
            });
            yield _frameKind(K.RP, rowBuf);
            rpRowsSent++;
          }
        }
        yield _framePhaseEnd(K.RP, rpRowsSent, null);

        const endBuf = encode("SnapshotEnd", {
          rowCount: stateRowsSent,
          txRowCount: txRowsSent,
          commitRowCount: commitRowsSent,
          txsFullRoot: hexToBytes(txsFullRoot),
          commitsFullRoot: hexToBytes(commitsFullRoot),
          rotationRowCount: rotationRowsSent,
          rotationsFullRoot: hexToBytes(rotationsFullRoot),
          certRowCount: certRowsSent,
          certsFullRoot: hexToBytes(certsFullRoot),
          rpRowCount: rpRowsSent,
        });
        yield _frameKind(K.END, endBuf);
      })())), _abandoned]);
      // Half-close our write direction so the client's read loop sees a clean
      // EOF and stops waiting. Without it the client blocks until its download
      // deadline (~180s) and treats a complete serve as a timeout.
      if (typeof stream.closeWrite === "function") {
        await Promise.race([stream.closeWrite(), _abandoned]);
      }
    } catch (err) {
      log.warn(`Snapshot: stream write ${_serveStalled ? "stalled" : "failed"} to ${remotePeer}: ${err.message}`);
      return;
    } finally {
      if (_serveStallTimer) clearTimeout(_serveStallTimer);
      clearTimeout(_serveDeadline);
      _activeServes--;
      if (_activeServeStreams.get(remotePeer) === stream) _activeServeStreams.delete(remotePeer);
    }

    // "sent" is handed to the kernel; the tail still needs INFLIGHT_BOUND / rate to land.
    const rate = _servedBytes / Math.max(1, nowMs() - _serveStartedAt);   // bytes per ms
    const drainMs = Math.min(SNAPSHOT_SERVE.DRAIN_GRACE_MAX_MS,
      Math.max(SNAPSHOT_SERVE.DRAIN_GRACE_MIN_MS, SNAPSHOT_SERVE.INFLIGHT_BOUND_BYTES / Math.max(rate, 1e-6)));
    _draining.set(remotePeer, nowMs() + drainMs);
    _metrics.serves_completed = (_metrics.serves_completed || 0) + 1;
    _metrics.last_serve_bytes = _servedBytes;
    _metrics.last_serve_rows = stateRowsSent + txRowsSent + commitRowsSent
      + rotationRowsSent + certRowsSent + rpRowsSent;
    log.notice(
      `Snapshot: sent round ${latest.round} → ${remotePeer} ` +
      `(${(_servedBytes / (1024 * 1024)).toFixed(1)} MB, state=${stateRowsSent} txs=${txRowsSent} commits=${commitRowsSent} ` +
      `rotations=${rotationRowsSent} certs=${certRowsSent}@[${certFromRound},${certToRound}] ` +
      `rp=${rpRowsSent})`
    );
  }

  function isServingTo(peerId) {
    if (_activeServeStreams.has(peerId)) return true;
    const until = _draining.get(peerId);
    if (until === undefined) return false;
    if (nowMs() < until) return true;
    _draining.delete(peerId);
    return false;
  }

  // ── Cert retention pins (sender side) ───────────────────────────────────
  // A slow download outlasts GC_DEPTH; without the pin the source has pruned the
  // joiner's catch-up range and answers snapshot_required, and the joiner loops.
  function _prunePins() {
    const cutoff = nowMs() - SNAPSHOT_SERVE.CERT_PIN_MAX_MS;
    for (const [peer, pin] of _certPins) if (pin.since < cutoff) _certPins.delete(peer);
  }

  /** Lowest round any in-flight joiner still needs; 0 when nothing is pinned. */
  function certRetentionFloor() {
    _prunePins();
    let floor = 0;
    for (const pin of _certPins.values()) if (floor === 0 || pin.fromRound < floor) floor = pin.fromRound;
    return floor;
  }

  /** The joiner asked for certs from `fromRound`: it holds everything below. */
  function advanceCertPin(peerId, fromRound) {
    _draining.delete(peerId);
    const pin = _certPins.get(peerId);
    if (!pin) return;
    if (fromRound > pin.fromRound) pin.fromRound = fromRound;
  }

  function releaseCertPin(peerId) { _certPins.delete(peerId); }

  function lastInstallSource() { return _lastInstallSource; }

  // ── Client: request a snapshot from a peer and install it ────────────────
  /**
   * Pull a state snapshot from a peer, verify it cryptographically, install
   * it atomically. Returns a descriptor of what was installed.
   *
   * @param {string} peerId                 libp2p peer ID string
   * @param {Object} [opts]
   * @param {number} [opts.minRound]        require a commit at or after this round
   * @param {string} [opts.requesterNodeId] optional — for server-side logging
   * @returns {Promise<{ round, consensus_index, rows_installed, state_merkle_root, txs_merkle_root }>}
   */
  // allowRegression: a committee majority has confirmed our state is wrong, so commits we hold
  // past the peer's snapshot are not the network's; the install replaces that history.
  async function requestSnapshotFromPeer(peerId, { minRound = 0, requesterNodeId = "", allowRegression = false } = {}) {
    if (!network) throw new Error("snapshot: no network node");

    // First-wins guard: if another install already completed or is in progress
    // this sync cycle, skip — the winning install's state is authoritative.
    if (_snapInstalled) {
      log.debug(`Snapshot: skipping request from ${peerId.slice(0, 12)} — already installed this sync cycle`);
      return null;
    }
    if (_snapInstallInProgress) {
      log.debug(`Snapshot: skipping request from ${peerId.slice(0, 12)} — install already in progress`);
      return null;
    }
    _snapInstallInProgress = true;
    _installOpening = true;
    _installFlagSince = nowMs();
    const gen = ++_installGen;
    const owns = () => gen === _installGen;
    const pausesOrdering = !!bullshark && typeof bullshark.pauseOrdering === "function";
    if (pausesOrdering) bullshark.pauseOrdering();
    let markerArmed = false;   // in_progress written for this attempt
    let markerBefore = "";     // what an earlier attempt or a stop left there
    let anyRowLanded = false;  // at least one batch reached the DB
    let final = false;
    const markFinal = async (round) => {
      if (final) return;
      anyRowLanded = true;                      // what follows is not undone by an abort
      dag.setConsensusMeta(SNAPSHOT_INSTALL_MARKER_KEY, `in_progress:${Number(round)}${FINAL}`);
      await dag.flushState();
      final = true;
    };
    let bulkBegun = false;
    let installedOk = false;

    log.info(`Snapshot: requesting from ${peerId.slice(0, 12)}... (min_round=${minRound})`);

    // openStream is inside the try so any connection failure clears
    // _snapInstallInProgress via the catch below instead of leaking it.
    let stream;
    try {
      stream = await network.openStream(peerId, SNAPSHOT_PROTOCOL);
      if (!owns()) throw new Error("install superseded: its open wedged and was cleared");
      // Write the request (one frame, length-prefixed for symmetry with the
      // server-side framing — server reads exactly one message).
      const reqBuf = encode("SnapshotRequest", { minRound, requesterNodeId });
      // Write the framed request then closeWrite(): half-close WRITE while READ
      // stays open. sink([x]) alone races the flush on Node 24 (server reads 0
      // bytes) and holding the write open never flushes.
      await stream.sink([_frame(reqBuf)]);
      if (typeof stream.closeWrite === "function") {
        await stream.closeWrite();
      }

      // Install each frame in-place as it arrives, bounded memory (the old
      // buffer-then-verify path OOM'd ~400MB joiners); phase roots verify at each
      // trailer, ack-quorum + chain-of-trust gate go-live at END.
      // FORK TRAP: state installs before its ack attestation verifies (the anchoring
      // chain-of-trust arrives later on the wire). Safe only because the node stays
      // syncing and the crash marker guards the partial state until END passes.
      const txsRoot = createTxsFullRootBuilder();
      const commitsRoot = createCommitsFullRootBuilder();
      const rotationsRoot = createRotationsFullRootBuilder();
      const certsRoot = createCertsFullRootBuilder();
      const nodePubKeys = new Map();            // node_id → public_key (hex)
      const streamedPks = new Map();            // table → Set(pk): reconcile keep-set
      const rotationRows = [];                  // few + tiny; chain-of-trust needs all
      const rpRows = [];                        // few; installed at RP boundary
      const seen = { state: 0, tx: 0, commit: 0, rotation: 0, cert: 0, rp: 0 };
      const streamedTxIds = new Set();          // reconcile keep-set for tx history
      const commitRounds = new Set();
      const commitIndexes = new Set();
      const phaseVerified = new Set();          // which phase trailers arrived
      let header = null, end = null;
      let verifiedRotations = [];
      let chainPubkeysAtRound = new Map();
      let derivedState = "", derivedTxs = "", derivedCommits = "", derivedRotations = "", derivedCerts = "";
      let totalBytes = 0;
      let txInstalled = 0;   // seen.tx counts frames; this counts non-skipped installs (dedup gate)

      // Batched in-place install with backpressure: buffer install thunks, flush
      // each batch as ONE transaction, and await the flush before reading more
      // frames so the pending-write queue (and peak memory) stays bounded.
      let batch = [];
      const flushBatch = async () => {
        if (batch.length === 0) return;
        const thunks = batch; batch = [];
        dag.runInTransaction(() => { for (const w of thunks) w(); });
        await dag.flushState();
        anyRowLanded = true;
      };
      const enqueue = (w) => { batch.push(w); };
      const maybeFlush = async () => { if (batch.length >= SNAPSHOT_INSTALL_BATCH_ROWS) await flushBatch(); };

      // Byte cap trips on a flood, stall timeout on a hang; either aborts so the
      // fetch retries another peer. Progress rides a periodic log + gauges.
      let loggedMB = 0;
      let snapTotalRows = 0;   // from header.total_rows, set on the HEADER frame below
      const onProgress = (total) => {
        totalBytes = total;
        _installFlagSince = nowMs();
        if (_installProgress) _installProgress.bytes = total;
        _metrics.install_in_progress_bytes = total;
        const rows = seen.state + seen.tx + seen.commit + seen.rotation + seen.cert + seen.rp;
        _metrics.install_in_progress_rows = rows;
        // The header's row total undercounts (certs keep landing while it streams); 100 is reserved for done.
        const pct = snapTotalRows > 0 ? Math.min(99, Math.floor((rows / snapTotalRows) * 100)) : 0;
        _metrics.install_in_progress_percent = pct;
        if (_installProgress) _installProgress.percent = pct;
        const mb = Math.floor(total / (25 * 1024 * 1024)) * 25;
        if (mb > loggedMB) {
          loggedMB = mb;
          log.notice(`Snapshot install progress: ${pct}% (${rows}/${snapTotalRows || "?"} rows, ${mb} MB streamed), peer=${peerId.slice(0, 12)}`);
        }
      };

      for await (const bodyFrame of _boundedFrameStream(
        stream, SNAPSHOT_DOWNLOAD.MAX_BYTES, SNAPSHOT_DOWNLOAD.STALL_MS, onProgress,
      )) {
        const kind = bodyFrame[0];
        const proto = bodyFrame.subarray(1);
        if (!header && kind !== K.HEADER) {
          throw new Error(`snapshot stream did not start with a header frame (kind=${kind})`);
        }
        // One header, then the phases in the order they are served, each whole before the next: what a later
        // one writes relies on what the ones before it proved.
        const of = kind === K.PHASE_END ? decode("SnapshotPhaseEnd", proto).kind : kind;
        if (header && of !== (PHASES[phaseVerified.size] ?? K.END)) throw new Error(`snapshot frame of kind ${of} out of order`);
        switch (kind) {
          case K.HEADER: {
            if (!owns()) throw new Error("install superseded: its open wedged and was cleared");
            _installOpening = false;
            header = decode("SnapshotHeader", proto);
            if (header.error) throw new Error(`peer declined snapshot: ${header.error}`);
            snapTotalRows = Number(header.totalRows) || 0;
            // Attested commits cannot fork, so an older snapshot while we are
            // self-consistent is pure regression (node3 took node1's stale
            // snapshot, 2026-07-10): refuse. With a broken state it IS
            // accepted: regress-then-replay-own-log is the recovery. So it is for an
            // install left unfinished: no peer may be as far as this node again.
            {
              const latestOwn = typeof dag.getLatestCommit === "function" ? dag.getLatestCommit() : null;
              if (!allowRegression && !_unfinished() && latestOwn && Number(header.round) < Number(latestOwn.round)
                && computeStateMerkleRoot(dag) === latestOwn.state_merkle_root) {
                throw new Error(
                  `peer snapshot round ${Number(header.round)} < our attested head ${latestOwn.round} ` +
                  `with consistent state , refusing regression`
                );
              }
            }
            // Crash marker BEFORE the first row: a reboot mid-install re-enters
            // syncing. NO wipe: rows upsert over existing state and stale rows are
            // pruned only after attestation at END, so an abort keeps entity_keys
            // intact (wiping them deadlocked recovery, prod 2026-07-10).
            _installProgress = { phase: "syncing", installed: 0, total: snapTotalRows, bytes: totalBytes, percent: 0 };
            // First: refused, no install has begun. narwhal clears it once this node's removed records are held.
            dag.setConsensusMeta(REPLAY_DUE_META_KEY, "1");
            markerBefore = String((typeof dag.getConsensusMeta === "function" && dag.getConsensusMeta(SNAPSHOT_INSTALL_MARKER_KEY)) || "");
            dag.setConsensusMeta(SNAPSHOT_INSTALL_MARKER_KEY, `in_progress:${Number(header.round)}${markerBefore.endsWith(FINAL) ? FINAL : ""}`);
            await dag.flushState();
            markerArmed = true;
            // A peer that agreed with it while this was being opened may have made the node ready again.
            if (narwhal && typeof narwhal.joinState === "function" && narwhal.joinState() !== "syncing") narwhal.enterSyncMode();
            _snapServing = true;
            // Route DB writes through per-table batchInsert with per-row
            // conflict semantics (Postgres only; no-op where unsupported).
            // endBulkInstall() runs in the finally.
            if (typeof dag.beginBulkInstall === "function") { dag.beginBulkInstall(); bulkBegun = true; }
            break;
          }
          case K.STATE: {
            const row = decode("SnapshotStateRow", proto);
            const table = row.table;
            if (!table || !row.canonicalJson) throw new Error("malformed SnapshotStateRow");
            const canonical = bytesToUtf8(row.canonicalJson);
            let parsed;
            try { parsed = parsePeerJson(canonical); }
            catch (err) { throw new Error(`row canonical_json parse failed: ${err.message}`); }
            // GH #60: collect the CURRENTLY-ACTIVE node key (valid_to_ts null)
            // so the ack-quorum check can resolve each signer to a pubkey.
            if (table === "entity_keys"
              && parsed.entity_type === "node"
              && parsed.valid_to_ts == null
              && parsed.public_key) {
              nodePubKeys.set(parsed.entity_id, parsed.public_key);
            }
            const rowPk = canonicalPk(table, parsed);
            if (rowPk != null) {
              let pkSet = streamedPks.get(table);
              if (!pkSet) { pkSet = new Set(); streamedPks.set(table, pkSet); }
              pkSet.add(rowPk);
            }
            enqueue(() => _installOneRow(table, parsed));
            seen.state++;
            await maybeFlush();
            break;
          }
          case K.TX: {
            const tx = _decodeFullRow(proto, "SnapshotTxRow", txsRoot, "tx");
            await markFinal(header.round);
            streamedTxIds.add(tx.tx_id);
            enqueue(() => { if (_installTxRow(tx)) txInstalled++; });
            seen.tx++;
            await maybeFlush();
            break;
          }
          case K.COMMIT: {
            const c = _decodeFullRow(proto, "SnapshotCommitRow", commitsRoot, "commit");
            const cRound = Number(c.round);
            const cIndex = Number(c.consensus_index || 0);
            // Refused at the first such row: the history must end below the header (a peer without
            // the cut streams later rows) and name each round and anchor index once.
            if (cRound >= Number(header.round)) {
              throw new Error(`snapshot carries a commit at round ${cRound}, at or past its header round ${Number(header.round)}: not cut at the header`);
            }
            if (commitRounds.has(cRound) || (cIndex > 0 && commitIndexes.has(cIndex))) {
              throw new Error(`snapshot commit history repeats round ${cRound} or consensus_index ${cIndex}`);
            }
            commitRounds.add(cRound);
            if (cIndex > 0) commitIndexes.add(cIndex);
            enqueue(() => dag.saveCommit(c));
            seen.commit++;
            await maybeFlush();
            break;
          }
          case K.ROTATION: {
            // Collected, not installed yet: chain-of-trust needs the whole
            // chain, and rotations install at the phase boundary AFTER the tx
            // dedup gate has read pre-snapshot committee_history.
            rotationRows.push(_decodeFullRow(proto, "SnapshotCommitteeRotationRow", rotationsRoot, "rotation"));
            seen.rotation++;
            break;
          }
          case K.CERT: {
            const c = _decodeFullRow(proto, "SnapshotCertRow", certsRoot, "cert");
            seen.cert++;
            const check = typeof verifyCert === "function"
              ? await verifyCert(c).catch(err => ({ valid: false, error: err.message }))
              : { valid: true };
            const refusal = check && check.valid && typeof admitCert === "function" ? admitCert(c) : null;
            if (!check || !check.valid || refusal) {
              _metrics.certs_rejected++;
              log.warn(`Snapshot: refused tail certificate ${String(c && c.hash || "").slice(0, 16)} (round ${c && c.round}): ${refusal || (check && check.error) || "check failed"}`);
              break;
            }
            enqueue(() => dag.saveCertificate(c));
            await maybeFlush();
            break;
          }
          case K.RP: {
            const row = decode("SnapshotStateRow", proto);
            if (row.table !== "rotation_participation") {
              throw new Error(`rp phase: expected table=rotation_participation, got "${row.table}"`);
            }
            try { rpRows.push(parsePeerJson(bytesToUtf8(row.canonicalJson))); }
            catch (err) { throw new Error(`rp row canonical_json parse failed: ${err.message}`); }
            seen.rp++;
            break;
          }
          case K.PHASE_END: {
            // Drain the phase's in-place installs before verifying its boundary.
            await flushBatch();
            const pe = decode("SnapshotPhaseEnd", proto);
            const peRoot = bytesToHex(pe.root);   // null when the trailer carries no root
            if (_installProgress) _installProgress.installed = seen.state + seen.tx + seen.commit + seen.rotation + seen.cert + seen.rp;
            switch (pe.kind) {
              case K.STATE: {
                if (Number(pe.count) !== seen.state) throw new Error(`state phase count mismatch: trailer=${pe.count} seen=${seen.state}`);
                // Root over the STREAMED rows only, read back through the mirror
                // so wire rows canonicalize. Local-only rows (no wipe) must not
                // contribute; they're pruned only after attestation at END.
                const rootAll = createStateRootBuilder();
                const rootByTable = new Map();
                for (const { table: t, row: r } of dag.iterateCanonicalState()) {
                  const set = streamedPks.get(t);
                  if (!set || !set.has(canonicalPk(t, r))) continue;
                  rootAll.addRowObject(t, r);
                  let tb = rootByTable.get(t);
                  if (!tb) { tb = { b: createStateRootBuilder(), n: 0 }; rootByTable.set(t, tb); }
                  tb.b.addRowObject(t, r); tb.n++;
                }
                derivedState = rootAll.finalize();
                const expected = bytesToHex(header.stateMerkleRoot);
                if (derivedState !== expected) {
                  const perTable = [...rootByTable]
                    .map(([t, v]) => `${t}(${v.n}):${v.b.finalize()}`).join(" ");
                  log.error(`Snapshot: state-root mismatch per-table (streamed rows) , ${perTable}`);
                  throw new Error(`state_merkle_root mismatch: expected ${expected?.slice(0, 16)}..., derived ${derivedState.slice(0, 16)}...`);
                }
                if (peRoot && peRoot !== expected) {
                  throw new Error("state phase trailer root disagrees with ack-signed header state_merkle_root");
                }
                break;
              }
              case K.TX: {
                if (Number(pe.count) !== seen.tx) throw new Error(`tx phase count mismatch: trailer=${pe.count} seen=${seen.tx}`);
                derivedTxs = txsRoot.finalize();
                if (derivedTxs !== peRoot) throw new Error(`txs_full_root mismatch: expected ${peRoot?.slice(0, 16) || "<empty>"}..., derived ${derivedTxs.slice(0, 16)}...`);
                // The streamed commit history replaces ours, saved as it arrives rather than held in
                // memory. Not auth material, and an abort leaves the marker set, so a resync follows.
                await markFinal(header.round);
                await dag.clearCommits();
                break;
              }
              case K.COMMIT: {
                if (Number(pe.count) !== seen.commit) throw new Error(`commit phase count mismatch: trailer=${pe.count} seen=${seen.commit}`);
                derivedCommits = commitsRoot.finalize();
                if (derivedCommits !== peRoot) throw new Error(`commits_full_root mismatch: expected ${peRoot?.slice(0, 16) || "<empty>"}..., derived ${derivedCommits.slice(0, 16)}...`);
                break;
              }
              case K.ROTATION: {
                if (Number(pe.count) !== seen.rotation) throw new Error(`rotation phase count mismatch: trailer=${pe.count} seen=${seen.rotation}`);
                derivedRotations = rotationsRoot.finalize();
                if (derivedRotations !== peRoot) throw new Error(`rotations_full_root mismatch: expected ${peRoot?.slice(0, 16) || "<empty>"}..., derived ${derivedRotations.slice(0, 16)}...`);
                // Chain-of-trust: walk forward from LOCAL genesis, adopting each
                // rotation's pubkeys only after verifying its sigs against the
                // previously-trusted committee. Anchors the ack-quorum below.
                try { verifiedRotations = _verifyRotationChain(rotationRows); }
                catch (err) { _metrics.chain_walk_failures++; throw err; }
                chainPubkeysAtRound = _buildPubkeyLookup(verifiedRotations, Number(header.round));
                // Install now (post chain-of-trust, before certs/rp).
                dag.runInTransaction(() => { _installRotationRows(rotationRows, header); });
                await dag.flushState();
                break;
              }
              case K.CERT: {
                if (Number(pe.count) !== seen.cert) throw new Error(`cert phase count mismatch: trailer=${pe.count} seen=${seen.cert}`);
                derivedCerts = certsRoot.finalize();
                if (derivedCerts !== peRoot) throw new Error(`certs_full_root mismatch: expected ${peRoot?.slice(0, 16) || "<empty>"}..., derived ${derivedCerts.slice(0, 16)}...`);
                break;
              }
              case K.RP: {
                if (Number(pe.count) !== seen.rp) throw new Error(`rp phase count mismatch: trailer=${pe.count} seen=${seen.rp}`);
                dag.runInTransaction(() => { _installRpRows(rpRows); });
                await dag.flushState();
                break;
              }
              default:
                throw new Error(`unexpected snapshot phase-end kind ${pe.kind}`);
            }
            phaseVerified.add(pe.kind);
            break;
          }
          case K.END: {
            end = decode("SnapshotEnd", proto);
            break;
          }
          default:
            throw new Error(`unknown snapshot frame kind ${kind}`);
        }
      }

      if (!header) throw new Error("empty response from peer");
      if (!end) throw new Error("response missing SnapshotEnd terminator");
      await flushBatch();

      // Every phase must have delivered its trailer , a peer that omitted one
      // (to skip that phase's integrity root) is rejected. The serve always
      // emits all six, even for empty phases.
      for (const k of PHASES) {
        if (!phaseVerified.has(k)) throw new Error(`snapshot missing phase-end trailer for kind ${k}`);
      }
      // Terminator counts cross-check the per-phase counters.
      if (Number(end.rowCount || 0) !== seen.state
        || Number(end.txRowCount || 0) !== seen.tx
        || Number(end.commitRowCount || 0) !== seen.commit
        || Number(end.rotationRowCount || 0) !== seen.rotation
        || Number(end.certRowCount || 0) !== seen.cert
        || Number(end.rpRowCount || 0) !== seen.rp) {
        throw new Error(
          `SnapshotEnd count mismatch: end=[state=${end.rowCount} tx=${end.txRowCount} commit=${end.commitRowCount} ` +
          `rotation=${end.rotationRowCount} cert=${end.certRowCount} rp=${end.rpRowCount}] ` +
          `seen=[state=${seen.state} tx=${seen.tx} commit=${seen.commit} rotation=${seen.rotation} cert=${seen.cert} rp=${seen.rp}]`
        );
      }

      // ── Signature quorum ──────────────────────────────────────────────
      const anchorBatchHashHex = bytesToHex(header.anchorBatchHash);
      if (!anchorBatchHashHex) throw new Error("header missing anchor_batch_hash");
      const committee = header.committee || [];
      if (committee.length === 0) throw new Error("header missing committee");
      const quorum = computeQuorum(committee.length);
      const committeeSet = new Set(committee);

      const signerIds = header.ackSignerIds || [];
      const signatures = (header.ackSignatures || []).map(bytesToHex);
      // BFT-Time: each ack's signed_at is bound into the signature scope.
      // Parallel array — `signedAts[i]` corresponds to `signerIds[i]` and
      // `signatures[i]`. Coerce protobuf int64 (Long) → plain Number for
      // payload reconstruction.
      const signedAtsRaw = header.ackSignedAts || [];
      const signedAts = signedAtsRaw.map(v =>
        (typeof v === "object" && v !== null) ? Number(v.toString()) : Number(v || 0)
      );
      if (signerIds.length !== signatures.length) {
        throw new Error(`ack length mismatch: ${signerIds.length} signers vs ${signatures.length} sigs`);
      }
      if (signedAts.length !== signerIds.length) {
        throw new Error(`ack length mismatch: ${signerIds.length} signers vs ${signedAts.length} signed_ats — peer may be running pre-BFT-Time code`);
      }

      let validAcks = 0;
      const seenSigners = new Set();
      for (let i = 0; i < signerIds.length; i++) {
        const signer = signerIds[i];
        if (seenSigners.has(signer)) continue;   // no double-counting a signer
        if (!committeeSet.has(signer)) continue; // non-committee sig doesn't count toward quorum
        // Pubkey lookup prefers the CHAIN-ANCHORED committee (cryptographically
        // verified via _verifyRotationChain back to the LOCAL genesis committee)
        // over the peer-provided nodes table. Empty chain (pre-§4 peer or
        // legacy snapshot) falls through to nodePubKeys for backwards compat —
        // those snapshots predate chain-of-trust and rely on the older trust
        // model (operator-managed bootstrap addresses + state_merkle_root).
        const pubKey = chainPubkeysAtRound.get(signer) || nodePubKeys.get(signer);
        if (!pubKey) continue;                   // no public key available — can't verify
        // Reconstructed payload mirrors `_ackSignPayload` in certificate.js.
        // Without `signed_at` the signature wouldn't verify (signature scope
        // covers the timestamp).
        const payload = `ack:${anchorBatchHashHex}:${signer}:${signedAts[i]}`;
        if (mldsaVerify(payload, signatures[i], pubKey)) {
          seenSigners.add(signer);
          validAcks++;
        }
      }

      if (validAcks < quorum) {
        throw new Error(`insufficient ack quorum: ${validAcks}/${quorum} (committee=${committee.length})`);
      }

      // ── peer_committed_round validation ──────────────────────────────
      // peer_committed_round is peer's bullshark.lastCommittedRound at
      // serve time. Joiner advances its own bullshark counter to this
      // value after install — necessary because on idle networks the
      // latest commit row drifts far behind the live round (sparse).
      //
      // Sanity check: peer_committed_round >= snapshot.round. Peer
      // can't claim it's at a round older than its own latest commit.
      // (No need to also check "no commit in bundle > peer_committed_round"
      // — `dag.getLatestCommit()` is by construction the max-round row,
      // so any commit > peer_committed_round would already make
      // snapshot.round > peer_committed_round, tripping this same check.)
      //
      // State at peer_committed_round equals state at snapshot.round
      // because no NEW commit rows exist between them — the bundle
      // shipped every commit row up to and including the latest, the
      // joiner's commits_full_root verifies the bundle's integrity, and
      // 2f+1 acks attest the latest commit's state_merkle_root. Trust
      // chain: 2f+1 → latest commit's state → no later commits → state
      // unchanged through peer_committed_round.
      const snapshotRound = Number(header.round);
      const peerCommittedRound = Number(header.peerCommittedRound || 0);
      if (peerCommittedRound > 0 && peerCommittedRound < snapshotRound) {
        throw new Error(`peer_committed_round (${peerCommittedRound}) < snapshot round (${snapshotRound}) — peer is lying about its current state`);
      }

      // peer_consensus_index sanity: peer can't claim a smaller anchor
      // count than the snapshot's commit row already proves.
      const snapshotConsensusIndex = Number(header.consensusIndex || 0);
      const peerConsensusIndex = Number(header.peerConsensusIndex || 0);
      if (peerConsensusIndex > 0 && peerConsensusIndex < snapshotConsensusIndex) {
        throw new Error(`peer_consensus_index (${peerConsensusIndex}) < snapshot consensus_index (${snapshotConsensusIndex}) — peer is lying about its anchor count`);
      }
      const peerLastAnchorTs = Number(header.peerLastAnchorTs || 0);
      if (peerLastAnchorTs > 0 && peerLastAnchorTs < Number(header.certTimestamp || 0)) {
        throw new Error(`peer_last_anchor_ts (${peerLastAnchorTs}) is older than the snapshot's own anchor time (${header.certTimestamp})`);
      }
      // Unsigned and from one peer: bounded as an acker bounds a batch time, so a lie costs at most
      // seconds of anchor time (and the root check then resyncs this node), never a far-future floor.
      if (peerLastAnchorTs > nowMs() + BATCH_TIME_MAX_AHEAD_MS) {
        throw new Error(`peer_last_anchor_ts (${peerLastAnchorTs}) is more than ${BATCH_TIME_MAX_AHEAD_MS} ms ahead of this node's clock`);
      }

      if (commitIndexes.has(snapshotConsensusIndex)) {
        throw new Error(`snapshot commit history repeats the header's consensus_index ${snapshotConsensusIndex}`);
      }

      // ── Reconcile ─────────────────────────────────────────────────────
      // Delete local rows the peer didn't stream: the old wipe's deletion
      // exactness without its destructive window. Runs ONLY after attestation,
      // else an unattested stream could destroy honest auth material.
      const prunedRows = dag.pruneCanonicalStateExcept(streamedPks);
      if (prunedRows.length > 0) {
        await dag.flushState();
        log.notice(`Snapshot: reconcile pruned ${prunedRows.length} stale local row(s) absent from the snapshot`);
      }
      const streamedRotations = new Set(rotationRows.map(r => Number(r.rotation_number)));
      if (streamedRotations.size > 0) {
        const droppedRotations = await dag.pruneCommitteeRotationsAfter(Math.max(...streamedRotations));
        if (droppedRotations.length > 0) {
          log.notice(`Snapshot: reconcile dropped local rotation(s) ${droppedRotations.join(",")} past the snapshot's history`);
        }
      }
      // A streamed rotation tx skipped as a duplicate of ours (same rotation, same payload) stands
      // for our own copy, so that copy stays; a rotation the snapshot did not ship does not.
      for (const tx of dag.getTxsByType(TX_TYPES.COMMITTEE_ROTATION)) {
        const rn = tx.data?.rotation_number;
        if (rn == null || !streamedRotations.has(Number(rn))) continue;
        const installedRotation = dag.getCommitteeRotation(rn);
        if (installedRotation && installedRotation.payload_hash === tx.data?.payload_hash) streamedTxIds.add(tx.tx_id);
      }
      const prunedTxs = await dag.pruneTransactionsExcept(streamedTxIds);
      if (prunedTxs.length > 0) {
        log.notice(`Snapshot: reconcile pruned ${prunedTxs.length} local tx row(s) absent from the snapshot`);
      }
      // Tx history is a union of local + peer rows: local REGISTER_CONTENT
      // copies superseded by the canonical registration (content.tx_id) are
      // pruned, or same-ctid duplicates accumulate across resyncs (2026-07-12).
      if (typeof dag.pruneSupersededContentTxs === "function") {
        const dupes = dag.pruneSupersededContentTxs();
        if (dupes.length > 0) {
          await dag.flushState();
          log.notice(`Snapshot: pruned ${dupes.length} superseded content tx row(s) from history`);
        }
      }
      // Full-table root must now equal the attested streamed-set root;
      // that proves the reconcile left exactly the peer's state.
      const fullStateRoot = computeStateMerkleRoot(dag);
      if (fullStateRoot !== derivedState) {
        const perTable = computeStateMerkleRootPerTable(dag)
          .map(t => `${t.table}(${t.count}):${t.root}`).join(" ");
        log.error(`Snapshot: post-reconcile state-root mismatch per-table , ${perTable}`);
        throw new Error(`post-reconcile state root ${fullStateRoot.slice(0, 16)}... != attested ${derivedState.slice(0, 16)}...`);
      }

      // ── Finalize: header commit row + clear marker → go-live ──────────
      // Every other row installed in-place as it streamed. The header's commit
      // row is written LAST, only now that ack-quorum + chain-of-trust + every
      // phase root have verified. Clearing the crash marker (durably, AFTER the
      // header commit is durable) is the instant the install becomes a
      // trusted checkpoint , before this, a crash stays in syncing and resyncs.
      dag.runInTransaction(() => { _installHeaderCommitRow(header); });
      await dag.flushState();
      // Bullshark moves to the snapshot before the marker is cleared: a stop in between must never leave
      // this state with the anchor from before the install, or the anchors between are applied to it again.
      // Nothing is ordered meanwhile, and it is done before any AE tick can re-detect a deferred commit or
      // BFT-time violation.
      resetTakeovers(dag);
      resetRegisteredAgain(dag);
      if (typeof onSnapshotInstalled === "function") {
        let stored = true;
        try {
          stored = onSnapshotInstalled(Math.max(peerCommittedRound, snapshotRound), Math.max(peerConsensusIndex, snapshotConsensusIndex), peerLastAnchorTs);
        } catch (err) {
          stored = false;
          log.error(`Snapshot: onSnapshotInstalled callback failed: ${err.message} — node may experience BFT-time violations or stale pending commits until restart`);
        }
        if (stored === false) throw new Error("the snapshot's anchor could not be stored");
      }
      dag.setConsensusMeta(SNAPSHOT_INSTALL_MARKER_KEY, "");
      await dag.flushState();
      _snapServing = false;

      const installed = {
        state: seen.state, txs: txInstalled, commits: seen.commit,
        rotations: seen.rotation, certs: seen.cert, rp: seen.rp,
      };
      _metrics.installs_completed = (_metrics.installs_completed || 0) + 1;
      _metrics.last_install_rows = seen.state + seen.tx + seen.commit + seen.rotation + seen.cert + seen.rp;
      _metrics.last_install_bytes = totalBytes;
      _metrics.install_in_progress_bytes = 0;
      _metrics.install_in_progress_rows = 0;
      _installProgress = null;

      log.notice(
        `Snapshot: installed round=${header.round} consensus_index=${Number(header.consensusIndex || 0)} ` +
        `rows=${installed.state}/state ${installed.txs}/txs ${installed.commits}/commits ` +
        `${installed.rotations}/rotations ${installed.certs}/certs ${installed.rp}/rp ` +
        `(${(totalBytes / (1024 * 1024)).toFixed(1)} MB streamed) ` +
        `acks=${validAcks}/${committee.length} peer=${peerId.slice(0, 12)}`
      );

      // Hand off to narwhal: syncing → catching_up. Production stays
      // gated until anti-entropy asserts our state_merkle_root matches
      // 2f+1 of authorized peers and the cert tail reaches peerCommittedRound.
      if (narwhal && typeof narwhal.markSnapshotInstalled === "function") {
        // With the marker gone a peer may have made the node ready before this: its removed records would not be held.
        if (typeof narwhal.joinState === "function" && narwhal.joinState() !== "syncing") narwhal.enterSyncMode();
        narwhal.markSnapshotInstalled(snapshotRound, peerCommittedRound);
      }

      installedOk = true;
      if (owns()) {
        _snapInstalled = true;
        _snapInstallInProgress = false;
      }
      _lastInstallSource = peerId;
      return {
        round: Number(header.round),
        consensus_index: Number(header.consensusIndex || 0),
        // Peer's bullshark.lastCommittedRound at serve time — joiner's
        // peer-sync layer reads this and calls bullshark.markOrderedUpTo
        // so the joiner's committed_round counter aligns with peer's.
        // Without this advance, anti-entropy would falsely detect a
        // "behind by N rounds" gap on idle networks (latest commit row
        // far behind live round) and loop trying to pull non-existent
        // certs.
        peer_committed_round: peerCommittedRound,
        // Peer's bullshark counter at serve time — joiner's peer-sync
        // layer adopts this so all in-sync nodes share the same
        // network-wide anchor count. Without this, each node's
        // consensus_index drifts based on local restart history.
        peer_consensus_index: peerConsensusIndex,
        rows_installed: installed.state + installed.txs + installed.commits + installed.rotations + installed.certs + installed.rp,
        state_rows_installed: installed.state,
        tx_rows_installed: installed.txs,
        commit_rows_installed: installed.commits,
        rotation_rows_installed: installed.rotations,
        cert_rows_installed: installed.certs,
        rp_rows_installed: installed.rp,
        state_merkle_root: derivedState,
        txs_merkle_root: bytesToHex(header.txsMerkleRoot),
        txs_full_root: derivedTxs,
        commits_full_root: derivedCommits,
        rotations_full_root: derivedRotations,
        certs_full_root: derivedCerts,
      };
    } catch (err) {
      // Past-the-header abort leaves canonical state mixed (old rows + the
      // upserted prefix). Keep it: the marker + syncing gate keep it invisible
      // to consensus, entity_keys stay live so the retry can still authorize
      // peers, and the next install's upsert+prune reconciles it exactly.
      // Before any row landed there is nothing mixed; the marker would only
      // refuse ready on state that is exactly what it was (AZ, 147 refusals/10 min).
      if (owns()) {
        if (markerArmed && !anyRowLanded) {
          try {
            // One that was there before stands for rows an earlier attempt left.
            dag.setConsensusMeta(SNAPSHOT_INSTALL_MARKER_KEY, markerBefore);
            if (typeof dag.flushState === "function") await dag.flushState();
            log.warn(`Snapshot: aborted from ${peerId.slice(0, 12)} before any row landed, install marker ${markerBefore ? "as before" : "cleared"}`);
          } catch { /* the marker path resolves it on the next AE tick */ }
        }
        _snapInstallInProgress = false;
        _installOpening = false;
        _snapServing = false;
        _installProgress = null;
        _metrics.install_in_progress_bytes = 0;
        _metrics.install_in_progress_rows = 0;
      }
      throw err;
    } finally {
      // Always leave bulk mode: buffers are drained at every batch flush, so
      // on error this only drops rows the retry will re-stream anyway.
      if (bulkBegun && typeof dag.endBulkInstall === "function") dag.endBulkInstall();
      if (stream) { try { stream.close(); } catch { /* ignore */ } }
      if (pausesOrdering && owns()) {
        try {
          if (!installedOk && markerArmed && anyRowLanded) _holdOrdering();
          else {
            if (installedOk) _orderingHeld = false;
            _resumeOrderingUnlessHeld();
          }
        } catch (err) { log.error(`Snapshot: resuming commit ordering after install failed: ${err.message}`); }
      }
    }
  }

  // ── Per-phase install helpers ────────────────────────────────────────────
  // Shared by the atomic _installSnapshot (buffer path) and the streaming
  // install-in-place path (#132). Each writes via the DAG's public
  // save*/addTx methods, so it respects any active runInTransaction buffer
  // (batched flush) exactly as a direct call would , the streaming path calls
  // them inside per-batch transactions, _installSnapshot inside one big one.

  // GH #32 dedup gate + addTx. Skips a COMMITTEE_ROTATION tx whose
  // rotation_number already exists in committee_history with the SAME
  // payload_hash (same logical rotation , keep the canonical physical row so
  // computeTxsMerkleRoot's ordered set doesn't gain a duplicate). A divergent
  // payload_hash is logged and installed anyway (upstream chain-of-trust is
  // the authoritative gate; this layer is defense-in-depth). committee_history
  // is read pre-snapshot here because rotations install AFTER the tx phase.
  // Returns true if installed, false if skipped.
  function _installTxRow(tx) {
    if (tx.tx_type === TX_TYPES.COMMITTEE_ROTATION) {
      const rn = tx.data?.rotation_number;
      const existing = (rn != null) ? dag.getCommitteeRotation(rn) : null;
      if (existing && existing.payload_hash === tx.data?.payload_hash) return false;
      if (existing && existing.payload_hash !== tx.data?.payload_hash) {
        log.warn(
          `Snapshot install: rotation ${rn} payload_hash mismatch ` +
          `local=${existing.payload_hash?.slice(0, 12)} ` +
          `snapshot=${tx.data?.payload_hash?.slice(0, 12)} ` +
          `(upstream chain-of-trust verifier should have caught this)`,
        );
      }
    }
    dag.addTx(tx);
    return true;
  }

  // Install committee_history rotations (already chain-of-trust verified up
  // the call chain). saveCommitteeRotation is INSERT OR REPLACE by
  // rotation_number, so it overwrites any prior local divergent row without a
  // destructive pre-clear. committed_at is the time-epoch boundary marker:
  // trust the shipped value only when sane (>= BFT genesis), else fall back to
  // the header's BFT ts , a marker in the current bucket can only suppress a
  // boundary fire until the next real one, never fabricate an ancient bucket.
  function _installRotationRows(rotations, header) {
    const markerFloor = CONSENSUS.BFT_TIME_GENESIS_MS;
    const headerTs = Math.max(Number(header.committedAt) || 0, markerFloor);
    let n = 0;
    for (const r of rotations || []) {
      const shipped = Number(r.committed_at);
      dag.saveCommitteeRotation({
        ...r,
        committed_at: (Number.isFinite(shipped) && shipped >= markerFloor) ? shipped : headerTs,
      });
      n++;
    }
    return n;
  }

  // #75 RP install. Wipe the joiner's rows for every rotation_number the
  // snapshot ships FIRST (so keys absent in the snapshot become absent
  // locally, no stale leak), then write the snapshot's rows.
  function _installRpRows(rpRows) {
    const rows = rpRows || [];
    if (rows.length === 0
      || typeof dag.deleteRotationParticipationByRotation !== "function"
      || typeof dag.setRotationParticipation !== "function") return 0;
    const rotationsInSnapshot = new Set();
    for (const r of rows) { if (r && r.rotation_number != null) rotationsInSnapshot.add(r.rotation_number); }
    for (const rotation of rotationsInSnapshot) dag.deleteRotationParticipationByRotation(rotation);
    let n = 0;
    for (const r of rows) {
      if (!r || r.node_id == null || r.rotation_number == null) continue;
      dag.setRotationParticipation(r.node_id, r.rotation_number, Number(r.bucket) || 0, Number(r.count) || 0);
      n++;
    }
    return n;
  }

  // Header's commit row , the freshly-attested checkpoint whose
  // state_merkle_root the ack quorum signed. #50: persist anchor_batch_hash so
  // the joiner stays serve-capable after the anchor cert is GC'd. BFT-Time
  // int64 fields coerce protobuf Long → Number.
  function _installHeaderCommitRow(header) {
    dag.saveCommit(_headerCommitRecord(header));
  }

  function _headerCommitRecord(header) {
    const _toInt = (v) => (typeof v === "object" && v !== null) ? Number(v.toString()) : Number(v || 0);
    const headerAnchorBatchHash = header.anchorBatchHash && header.anchorBatchHash.length
      ? bytesToHex(header.anchorBatchHash) : null;
    return {
      round: Number(header.round),
      anchor_cert_hash: bytesToHex(header.anchorCertHash),
      anchor_batch_hash: headerAnchorBatchHash,
      leader_node_id: header.leaderNodeId,
      committee: header.committee || [],
      support_count: Number(header.supportCount || 0),
      consensus_index: Number(header.consensusIndex || 0),
      committed_at: header.committedAt,
      state_merkle_root: bytesToHex(header.stateMerkleRoot),
      txs_merkle_root: bytesToHex(header.txsMerkleRoot),
      ack_signer_ids: header.ackSignerIds || [],
      ack_signatures: (header.ackSignatures || []).map(bytesToHex),
      ack_signed_ats: (header.ackSignedAts || []).map(_toInt),
      cert_timestamp: _toInt(header.certTimestamp),
    };
  }

  function _installSnapshot(header, queues, snapBytes) {
    // Atomic install — every row, every tx, every commit, plus the
    // header's commit row land together or nothing does. Uses DAG's
    // public save* / addTx methods so write paths match normal
    // consensus application (column defaults, integer coercion, etc.).
    //
    // Order:
    //   1. Derived state rows (identities, content, nodes, etc.)
    //   2. Pre-snapshot transactions (#49, addTx preserves the committed
    //      canonical form because its auto-fill is gated on tx_id
    //      being absent. verifyTxId runs as defense-in-depth behind the
    //      snapshot-layer txs_full_root. _updatePrev fires per-row;
    //      installing in tx_id-ascending order leaves _prev pointing at
    //      [highest, second-highest] — exactly the state a fresh
    //      bootstrap would compute, so the joiner's next submission
    //      chains off the installed history.)
    //   3. Pre-snapshot commits (#49 — every commit row except the
    //      latest, which is written from the header at the end)
    //   4. Header's commit row — the freshly-attested checkpoint
    // Install progress + size (operators poll via stats(); logs at ~10%).
    const _snapBytes = snapBytes || 0;
    const _snapTotalRows = (queues.stateRows?.length || 0) + (queues.txs?.length || 0)
      + (queues.commits?.length || 0) + (queues.rotations?.length || 0)
      + (queues.certs?.length || 0) + (queues.rp?.length || 0);
    const _snapMB = (_snapBytes / (1024 * 1024)).toFixed(1);
    log.notice(`Snapshot install: starting (${_snapTotalRows} rows, ${_snapMB} MB)`);
    _installProgress = { phase: "installing", installed: 0, total: _snapTotalRows, bytes: _snapBytes };
    let _installedN = 0;
    let _nextLogAt = _snapTotalRows > 0 ? Math.ceil(_snapTotalRows / 10) : Infinity;
    const _tickProgress = (phase) => {
      _installedN++;
      if (_installedN >= _nextLogAt) {
        const pct = Math.floor((_installedN / _snapTotalRows) * 100);
        log.notice(`Snapshot install: ${pct}% (${_installedN}/${_snapTotalRows} rows, ${phase})`);
        _installProgress = { phase, installed: _installedN, total: _snapTotalRows, bytes: _snapBytes };
        _nextLogAt += Math.ceil(_snapTotalRows / 10);
      }
    };
    _snapServing = true;
    try {
      const _installResult = dag.runInTransaction(() => {
        // Wipe all canonical-state tables before installing the peer's rows.
        // Without this, extra rows from this node's divergent history survive
        // (INSERT OR REPLACE leaves rows with different PKs; INSERT OR IGNORE
        // never overwrites dedup_registry at all), so computeStateMerkleRoot
        // returns the wrong root after install and the catching_up watchdog
        // loops forever.
        dag.clearCanonicalState();

        let stateN = 0;
        for (const { table, row } of queues.stateRows) {
          _installOneRow(table, row);
          stateN++;
          _tickProgress("state");
        }

        // txs , dedup gate reads pre-snapshot committee_history (rotations
        // install below), skipping a same-payload rotation duplicate.
        let txN = 0;
        let rotationSkipped = 0;
        for (const tx of queues.txs) {
          if (_installTxRow(tx)) { txN++; _tickProgress("txs"); }
          else { rotationSkipped++; }
        }

        let commitN = 0;
        for (const c of queues.commits) {
          dag.saveCommit(c);
          commitN++;
          _tickProgress("commits");
        }

        const rotationN = _installRotationRows(queues.rotations, header);

        // §69: recent certs. saveCertificate is INSERT OR IGNORE on (hash) so
        // a re-arriving cert is a no-op. Sender ships in (round, author) order.
        let certN = 0;
        for (const c of (queues.certs || [])) {
          dag.saveCertificate(c);
          _tickProgress("certs");
          certN++;
        }

        const rpN = _installRpRows(queues.rp);

        _installHeaderCommitRow(header);

        return {
          state: stateN, txs: txN, commits: commitN,
          rotations: rotationN, certs: certN, rp: rpN,
          rotation_txs_skipped: rotationSkipped,
        };
      });
      log.notice(`Snapshot install: complete (${_snapTotalRows} rows, ${_snapMB} MB)`);
      resetTakeovers(dag);   // history was replaced without apply
      resetRegisteredAgain(dag);
      _metrics.installs_completed = (_metrics.installs_completed || 0) + 1;
      _metrics.last_install_rows = _snapTotalRows;
      _metrics.last_install_bytes = _snapBytes;
      return _installResult;
    } finally {
      _snapServing = false;
      _installProgress = null;
    }
  }

  /**
   * §4 + #34 — chain-of-trust walk for incoming snapshot rotations.
   *
   * Anchored at the LOCAL genesis committee (founding_nodes, hardcoded in this
   * node's binary, NOT from the peer-controlled snapshot). Walks rotations in
   * rotation_number order:
   *   - Rotation 0: must match the local genesis committee (every founding node
   *     id + pubkey), no signers/sigs (genesis IS the trust anchor).
   *   - Rotation N (N>=1): must have ≥ 2f+1 sigs from the previously-
   *     trusted committee, signed over `rotation:${payload_hash}:${signer}`.
   *     payload_hash is recomputed from the canonical claim and must match.
   *
   * Throws on any failure; the snapshot install is rejected atomically
   * before any state lands. This is the core defense against the
   * synthetic-snapshot attack — a fabricated chain breaks at rotation 1
   * because the attacker can't produce a genesis member's signature.
   */
  function _verifyRotationChain(rotations) {
    if (!Array.isArray(rotations) || rotations.length === 0) {
      // No rotation chain shipped (peer is pre-§4, or empty federation
      // somehow). Allow for now — the peer's nodes table + state acks
      // are the prior trust mechanism and remain in effect for fields
      // covered by state_merkle_root. New federations using §4 always
      // ship at least rotation 0.
      log.debug("Snapshot: no committee_history rows shipped — skipping chain-of-trust walk");
      return [];
    }

    // Local trust anchor: the genesis committee (founding_nodes) read from THIS
    // node's binary, not the snapshot. This is the cryptographic root that breaks
    // the chicken-and-egg in fresh-joiner verification. Sorted by node_id to match
    // how _bootstrapCommitteeRotationZero canonicalises rotation 0.
    const localGenesis = (Array.isArray(getGenesisPayload().founding_nodes) ? getGenesisPayload().founding_nodes : [])
      .filter((fn) => fn && fn.node_id && fn.public_key)
      .map((fn) => ({ node_id: fn.node_id, public_key: fn.public_key }))
      .sort((a, b) => (a.node_id < b.node_id ? -1 : a.node_id > b.node_id ? 1 : 0));
    if (localGenesis.length === 0) {
      throw new Error("local genesis has no founding_nodes, can't anchor chain-of-trust");
    }

    // Sort defensively — sender ships in rotation_number order, but we
    // verify the contract here so a misordered stream can't slip past.
    const ordered = [...rotations].sort((a, b) => a.rotation_number - b.rotation_number);

    let trustedPubkeys = Object.create(null);

    for (let i = 0; i < ordered.length; i++) {
      const rot = ordered[i];

      // Rotation_number contiguity. ordered[0] must be 0; each later
      // rotation must be exactly previous + 1. Same invariant
      // commit-handler enforces at write time; verifying it again here
      // catches a peer that omitted a rotation.
      if (i === 0 && rot.rotation_number !== 0) {
        throw new Error(`first rotation must be 0 (genesis), got ${rot.rotation_number}`);
      }
      if (i > 0 && rot.rotation_number !== ordered[i - 1].rotation_number + 1) {
        throw new Error(
          `rotation chain not contiguous: ${ordered[i - 1].rotation_number} → ${rot.rotation_number}`
        );
      }

      if (rot.rotation_number === 0) {
        // Genesis rotation. Must match the LOCAL genesis committee byte-for-byte
        // (every founding node's id + pubkey, same canonical order), and carry no
        // signers/sigs. prev_rotation must be null.
        if (rot.prev_rotation !== null) {
          throw new Error(`genesis rotation: prev_rotation must be null, got ${rot.prev_rotation}`);
        }
        if ((rot.signer_node_ids || []).length !== 0
          || (rot.signatures || []).length !== 0) {
          throw new Error("genesis rotation: must have no signers or signatures");
        }
        const peer = Array.isArray(rot.committee) ? rot.committee : [];
        const matches = peer.length === localGenesis.length && localGenesis.every((g, idx) =>
          peer[idx] && peer[idx].node_id === g.node_id && peer[idx].public_key === g.public_key);
        if (!matches) {
          throw new Error(
            `genesis rotation does not match LOCAL genesis committee: ` +
            `peer has ${peer.length} member(s), local has ${localGenesis.length}`
          );
        }
        // Adopt every genesis member as a trust root.
        for (const g of localGenesis) trustedPubkeys[g.node_id] = g.public_key;
        continue;
      }

      // Non-genesis rotation. Verify ≥ 2f+1 sigs from currently-trusted
      // committee. Reuses the exact predicate commit-handler runs at
      // write time, just over the trustedPubkeys we've built up rather
      // than dag.getCommitteeRotation(rn-1). This keeps both call sites
      // in lock-step on the security check.
      const expectedHash = shake256(canonicalJson({
        rotation_number: rot.rotation_number,
        effective_round: rot.effective_round,
        committee: rot.committee,
      }));
      if (rot.payload_hash !== expectedHash) {
        throw new Error(
          `rotation ${rot.rotation_number} payload_hash mismatch — recompute=${expectedHash.slice(0, 16)} ` +
          `claimed=${(rot.payload_hash || "").slice(0, 16)}`
        );
      }

      const signers = rot.signer_node_ids || [];
      const sigs = rot.signatures || [];
      if (signers.length === 0 || signers.length !== sigs.length) {
        throw new Error(
          `rotation ${rot.rotation_number}: signer_node_ids/signatures must be parallel non-empty (got ${signers.length}/${sigs.length})`
        );
      }

      let validSigs = 0;
      const seen = new Set();
      for (let j = 0; j < signers.length; j++) {
        const signerId = signers[j];
        if (seen.has(signerId)) continue;             // duplicate signers count once
        seen.add(signerId);
        const pubkey = trustedPubkeys[signerId];
        if (!pubkey) continue;                        // signer outside currently-trusted committee
        const message = `rotation:${rot.payload_hash}:${signerId}`;
        if (mldsaVerify(message, sigs[j], pubkey)) {
          validSigs++;
        }
      }

      const trustedSize = Object.keys(trustedPubkeys).length;
      const quorum = computeQuorum(trustedSize);
      if (validSigs < quorum) {
        throw new Error(
          `rotation ${rot.rotation_number}: insufficient sigs from previous committee — ` +
          `${validSigs}/${trustedSize} valid, need ${quorum}`
        );
      }

      // Adopt the new committee's pubkeys. These come from the rotation
      // tx itself (canonRotation.committee carries [{node_id, public_key}]),
      // NOT from the peer-provided nodes table. Each pubkey is endorsed
      // by 2f+1 sigs from the previously-trusted committee — the
      // cryptographic root of the chain-of-trust guarantee.
      trustedPubkeys = Object.create(null);
      for (const m of rot.committee) {
        if (m && m.node_id && m.public_key) {
          trustedPubkeys[m.node_id] = m.public_key;
        }
      }
    }

    log.debug(`Snapshot: chain-of-trust verified across ${ordered.length} rotations`);
    return ordered;
  }

  /**
   * Build a {node_id → public_key} lookup for the committee in effect at
   * `round`, drawn from the verified rotation chain. Returns the
   * committee from the latest rotation whose effective_round <= round.
   * Empty chain (pre-§4 peer) → empty map; caller falls back to other
   * pubkey sources.
   *
   * Used by ack-quorum verification on the snapshot header so signer
   * pubkeys come from the cryptographically-anchored chain rather than
   * the peer-provided nodes table.
   */
  function _buildPubkeyLookup(verifiedRotations, round) {
    const map = new Map();
    if (!Array.isArray(verifiedRotations) || verifiedRotations.length === 0) return map;
    let best = null;
    for (const r of verifiedRotations) {
      if (r.effective_round > round) continue;
      if (!best || r.rotation_number > best.rotation_number) best = r;
    }
    if (best) {
      for (const m of best.committee) {
        if (m && m.node_id && m.public_key) map.set(m.node_id, m.public_key);
      }
    }
    return map;
  }

  function _installOneRow(table, row) {
    switch (table) {
      case "identities":
        dag.saveIdentity(row);
        break;
      case "content":
        dag.saveContent(row);
        break;
      case "scores":
        // Row shape mirrors `_canonScore`: { tip_id, score, offense_count,
        // last_updated }. last_updated is sourced from `tx.timestamp` on
        // the sender so it's deterministic across nodes (#31).
        dag.setScore(row.tip_id, row.score, row.offense_count, row.last_updated);
        break;
      case "dedup_registry": {
        // tip_id is denormalised in the canonical row (used for fast
        // hash→tip_id lookups + included in state_merkle_root). Pass
        // it through so the sink's row matches the source byte-for-byte.
        // addDedupHash is first-write-wins: a stale same-hash local row
        // would survive re-apply and fail the root check on every retry,
        // so force the peer's row when the bytes differ.
        const cur = typeof dag.getDedupEntry === "function" ? dag.getDedupEntry(row.dedup_hash) : null;
        if (cur && (cur.created_at !== (row.created_at != null ? String(row.created_at) : null)
          || (cur.tip_id || null) !== (row.tip_id || null))) {
          dag.deleteCanonicalRow("dedup_registry", cur);
        }
        dag.addDedupHash(row.dedup_hash, row.created_at, row.tip_id || null);
        break;
      }
      case "owner_heads":
        dag.setOwnerHead(row.entity_key, row.tx_id);
        break;
      case "revocations": {
        // DB write is insert-ignore: delete a stale differing row first so
        // Postgres takes the peer's row like the mirror does.
        const cur = typeof dag.getRevocation === "function" ? dag.getRevocation(row.tip_id) : null;
        if (cur && (cur.tx_type !== row.tx_type || cur.timestamp !== row.timestamp || cur.tx_id !== row.tx_id)) {
          dag.deleteCanonicalRow("revocations", cur);
        }
        dag.addRevocation(row.tip_id, row.tx_type, row.timestamp, row.tx_id);
        break;
      }
      case "verification_providers":
        dag.saveVP(row);
        break;
      case "nodes":
        dag.saveNode(row);
        break;
      case "entity_keys":
        // GH #60: snapshot ships the full key history (every identity /
        // node / VP across all time, including pre-rotation entries).
        // Use the generalised saveEntityKey since the row already has
        // valid_from_ts + valid_to_ts pre-computed — we replay the
        // exact ranges the sender had.
        dag.saveEntityKey(row);
        break;
      case "prescan_reviews":
        dag.savePrescanReview(row);
        break;
      case "interests_registry":
        // Ships the full taxonomy: genesis seed + VP-extended runtime
        // entries. UPSERT semantics in saveInterest mean re-applying a
        // genesis-seeded row (already pre-installed by
        // _bootstrapInterestsRegistry on the joiner's first boot) is
        // idempotent.
        dag.saveInterest(row);
        break;
      case "domain_bindings":
        dag.saveDomainBinding(row);
        break;
      case "platform_links":
        dag.savePlatformLink(row);
        break;
      case "org_members":
        dag.saveOrgMember(row);
        break;
      case "protocol_params": {
        // The canonical row's `value` is the canonical-JSON string; parse it
        // back to the raw scalar so saveProtocolParam re-encodes to the
        // identical string. INSERT OR IGNORE means re-applying a genesis-seeded
        // height-0 row (already written by _writeGenesisBlock on first boot) is
        // idempotent; height>0 governance rows arrive only via snapshot. (#39)
        // First-write-wins, so a stale differing row at the same
        // (param_key, height) must be deleted for the peer's row to land.
        const cur = typeof dag.getProtocolParamAt === "function"
          ? dag.getProtocolParamAt(row.param_key, row.effective_from_height) : null;
        if (cur && (cur.value !== String(row.value) || cur.update_tx_id !== String(row.update_tx_id))) {
          dag.deleteCanonicalRow("protocol_params", cur);
        }
        dag.saveProtocolParam({
          param_key: row.param_key,
          value: JSON.parse(row.value),
          effective_from_height: row.effective_from_height,
          update_tx_id: row.update_tx_id,
        });
        break;
      }
      default:
        // Unknown tables are tolerated so adding a new canonical table on
        // the server doesn't hard-fail older joiners — they'll just skip
        // installing it. (The state_merkle_root already validated content.)
        log.warn(`Snapshot: unknown table "${table}" — skipping row install`);
    }
  }

  return {
    registerProtocol,
    requestSnapshotFromPeer,
    resetInstallState,
    recoverInterruptedInstall,
    resolveStaleInstallMarker,
    /** True while a snapshot download+install is actively running on this node.
     *  Lets anti-entropy avoid interrupting an in-flight install (which would
     *  leave partial state and fail the state-root verify). */
    isInstalling: () => _snapInstallInProgress,
    // The sender's pings share the saturated path; evicting mid-serve kills the transfer.
    isServingTo,
    certRetentionFloor,
    advanceCertPin,
    releaseCertPin,
    lastInstallSource,
    SNAPSHOT_PROTOCOL,
    /** Cumulative counters for /metrics. */
    stats: () => ({ metrics: { ..._metrics }, install: _installProgress }),
    // Exposed for unit tests
    _handleIncomingSnapshot,
    _verifyRotationChain,
    _installSnapshot,
    _installOneRow,
  };
}

// ─── Framing helpers ────────────────────────────────────────────────────────
// Length-prefix framing shared with /tip/sync/1.0.0; see network/framing.js.

/**
 * Read exactly one protobuf message off a libp2p stream (no length prefix —
 * single-message request path).
 */
async function _readOneMessage(stream, typeName) {
  // [4-byte BE length][body], no EOF dependency (sender may hold write open).
  // Legacy raw-protobuf never starts 0x00; a sane 4-byte prefix always does.
  const widthBytes = 4;
  const chunks = [];
  let total = 0;
  let deadline;
  const timer = new Promise((_, rej) => {
    deadline = setTimeout(() => rej(new Error("request read deadline")), SNAPSHOT_REQUEST.MAX_MS);
    deadline.unref?.();
  });

  function _assembled() { return Buffer.concat(chunks, total); }
  function _tryExtract() {
    if (total < 1) return null;
    const buf = _assembled();
    if (buf[0] !== 0) return { legacy: true, body: null };   // legacy raw , need EOF
    if (total < widthBytes) return null;
    const len = buf.readUIntBE(0, widthBytes);
    if (len > SNAPSHOT_REQUEST.MAX_BYTES) throw new Error("request too large");
    if (total >= widthBytes + len) return { legacy: false, body: buf.subarray(widthBytes, widthBytes + len) };
    return null;
  }

  const read = (async () => {
    for await (const chunk of stream.source) {
      const buf = chunk.subarray ? chunk.subarray() : chunk;
      total += buf.length;
      if (total > SNAPSHOT_REQUEST.MAX_BYTES + widthBytes) throw new Error("request too large");
      chunks.push(buf);
      const got = _tryExtract();
      if (got && !got.legacy) return got.body;
    }
    // EOF: legacy raw message is simply everything received.
    return total > 0 ? _assembled() : null;
  })();

  try {
    const body = await Promise.race([read, timer]);
    if (!body || body.length === 0) return null;
    return decode(typeName, body);
  } finally {
    clearTimeout(deadline);
  }
}


/**
 * Build an all-zero SnapshotHeader for the error-response path.
 */
function _emptyHeader(error) {
  return {
    round: 0,
    anchorCertHash: Buffer.alloc(0),
    leaderNodeId: "",
    committee: [],
    supportCount: 0,
    consensusIndex: 0,
    committedAt: 0,
    stateMerkleRoot: Buffer.alloc(0),
    txsMerkleRoot: Buffer.alloc(0),
    ackSignerIds: [],
    ackSignatures: [],
    anchorBatchHash: Buffer.alloc(0),
    error,
  };
}

// Forcibly tear down a stream (abort if the transport supports it, else close),
// swallowing errors. Used to stop a hostile/slow peer mid-download.
function _abortStream(stream, err) {
  try {
    if (typeof stream.abort === "function") stream.abort(err);
    else if (typeof stream.close === "function") stream.close();
  } catch { /* ignore */ }
}

// Yield each length-prefixed frame, bounded by a STALL timeout (re-armed on every
// byte and every installed frame, so only a genuine hang trips it, at any snapshot
// size) plus a byte flood-guard. Replaces the buffer-whole-body path that OOM'd.
async function* _boundedFrameStream(stream, maxBytes, stallMs, onProgress) {
  let stalled = false;
  let timer = null;
  const arm = () => {
    if (stalled) return;
    if (timer) clearTimeout(timer);
    timer = setTimeout(() => {
      stalled = true;
      _abortStream(stream, new Error("snapshot download stalled"));
    }, stallMs);
    timer.unref?.();
  };
  arm(); // a peer that never sends a single byte must still trip
  try {
    for await (const frame of streamFrames(stream.source, (_add, total) => {
      arm(); // progress: bytes arrived from the peer
      if (onProgress) onProgress(total);
      if (total > maxBytes) {
        _abortStream(stream, new Error("snapshot too large"));
        throw new Error(`snapshot download exceeds ${maxBytes}-byte cap (received >${total})`);
      }
    })) {
      arm(); // progress: installer pulled the next frame (finished the previous)
      yield frame;
    }
  } finally {
    if (timer) clearTimeout(timer);
  }
  if (stalled) throw new Error(`snapshot download stalled , no progress for ${stallMs}ms`);
}

module.exports = { createSnapshotHandler, _boundedFrameStream };
