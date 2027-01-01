/**
 * @file @tip-protocol/node/src/sync/sync-handler.js
 * @description Certificate sync protocol for TIP consensus.
 *
 * Handles new node catch-up and ongoing sync between peers.
 * Uses libp2p streams with Protobuf serialization.
 *
 * Protocol: /tip/sync/1.0.0
 *
 * Flow:
 *   1. New node opens stream to a peer
 *   2. Sends SyncRequest { from_round, merkle_root }
 *   3. Peer responds with batches of certificates (SyncResponse)
 *   4. Repeat until caught up (has_more = false)
 *   5. Close stream
 *
 * Also provides:
 *   - Merkle tree management (build, update, compare)
 *   - Auto-sync on peer connect (if roots differ)
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const { CONSENSUS } = require("../../../shared/protocol-constants");
const { nowMs } = require("../../../shared/time");
const { SNAPSHOT_SERVE } = require("../../../shared/constants");
const { createMerkleTree } = require("./merkle-tree");
const { encode, decode, bytesToHex, hexToBytes } = require("../network/proto");
const { serializeCertificate, deserializeCertificate } = require("../consensus/certificate-codec");
const { messageProblem } = require("../consensus/certificate");
const { frame, parseLengthPrefixedFrames } = require("../network/framing");
const { getLogger } = require("../logger");

const log = getLogger("tip.sync");

const SYNC_PROTOCOL = "/tip/sync/1.0.0";

// A request for certificates by their hashes: what one answer may hold, and how long it may take in all.
const FETCH_MAX_HASHES = 1000;
const FETCH_SERVE_BYTES = 16 * 1024 * 1024;
const FETCH_MAX_BYTES = 2 * FETCH_SERVE_BYTES;
const FETCH_TIMEOUT_MS = 5000;
// A certificate is never smaller than its two signatures (over 6 KB), so an answer has no more frames than this allows.
const SYNC_FRAMES_BASE = 1000;
const SYNC_FRAME_MIN_BYTES = 1024;

/**
 * Create the sync handler.
 *
 * @param {Object} options
 * @param {Object} options.dag         DAG store (certificates + txs)
 * @param {Object} options.network     libp2p network node
 * @param {Object} options.consensus   Consensus orchestrator (for commit handler)
 * @returns {Object} Sync handler
 */
/**
 * @param {Object} options
 * @param {Object} options.dag         DAG store
 * @param {Object} options.network     libp2p network node
 * @param {Function} options.isAuthorizedPeer  (peerId) => boolean
 */
function createSyncHandler({ dag, network, isAuthorizedPeer = () => false, onCertsImported = null, preVerifyTxs = null, onCertSyncRequest = null, verifyCert = null, admitCert = null }) {
  // Pulled certificates pass the same check as gossip (cert-gate.js). The
  // node always wires it; only bare test harnesses run without it.
  if (typeof verifyCert !== "function") {
    log.warn("Sync: no certificate check wired; pulled certificates are stored unchecked (test harness only)");
  }
  const _syncMetrics = { certs_rejected: 0 };
  // Build Merkle tree from existing certificates
  let _merkle = _buildMerkleFromDAG();

  /**
   * Build the Merkle tree from the live cert set in a single O(cert_count) read.
   * createMerkleTree sorts the leaves, so the root is a deterministic summary of
   * "what's in my DAG", identical across nodes holding the same live cert set.
   * Used for the one-time startup build and for GC re-alignment; steady-state
   * updates go through add()/addBatch() on the persistent tree, not a rebuild.
   */
  function _buildMerkleFromDAG() {
    const hashes = dag.getAllCertificateHashes ? dag.getAllCertificateHashes() : [];
    return createMerkleTree({ initialHashes: hashes });
  }

  /**
   * A cert was saved (anchor commit or live gossip). Insert its leaf into the
   * persistent tree (sorted insert + mark dirty); the tree recompute defers to
   * the next root() read. Cheap, per-cert, no DAG scan — replaces the former
   * full rebuild whose cost grew with uptime.
   */
  function onCertificateCommitted(certHash) {
    if (certHash) _merkle.add(certHash);
  }

  /**
   * The bullshark cert-GC pruned old certs from the DAG. Re-source the tree from
   * the post-prune live set so its leaves stay GC-aligned across nodes. Cheap
   * (single read) and infrequent (per GC tick, not per cert).
   */
  function onCertsPruned() {
    _merkle = _buildMerkleFromDAG();
  }

  /**
   * Get current Merkle root.
   * @returns {string}
   */
  function merkleRoot() {
    return _merkle.root();
  }

  /**
   * Register the sync protocol handler on the libp2p node.
   * This handles incoming sync requests from peers that need to catch up.
   */
  async function registerProtocol() {
    if (!network || !network.node) {
      log.warn("No network node — sync protocol not registered");
      return;
    }

    await network.handle(SYNC_PROTOCOL, async ({ stream, connection }) => {
      const remotePeer = connection?.remotePeer?.toString() || "unknown";
      try {
        if (!isAuthorizedPeer(remotePeer)) {
          log.warn(`Sync: rejected request from unauthorized peer ${remotePeer}`);
          try { stream.close(); } catch { /* ignore */ }
          return;
        }
        await _handleIncomingSync(stream, remotePeer);
      } catch (err) {
        log.error(`Sync handler error from ${remotePeer}: ${err.message}`);
        try { stream.close(); } catch { /* ignore */ }
      }
    });

    log.info(`Sync protocol registered: ${SYNC_PROTOCOL}`);
  }

  /**
   * Handle an incoming sync request — stream certificates the peer is missing
   * as length-prefixed frames (§19).
   *
   * Wire format (response stream):
   *   [SyncResponseHeader][Certificate][Certificate]...[SyncResponseFooter]
   *
   * Streaming the body frame-by-frame (rather than encoding one giant
   * SyncResponse) eliminates the O(N) memory spike on the sender —
   * critical once the DAG gets large enough that the encoded aggregate
   * would approach or exceed 16 MB.
   */
  const _serving = new Map();         // remotePeer → until ms: a delivered cert tail still draining
  const _servesInFlight = new Map();  // remotePeer → cert tails being streamed now

  function isServingTo(peerId) {
    if (_servesInFlight.has(peerId)) return true;
    const until = _serving.get(peerId);
    if (until === undefined) return false;
    if (nowMs() < until) return true;
    _serving.delete(peerId);
    return false;
  }

  async function _handleIncomingSync(stream, remotePeer) {
    // Request is still a single unframed message — one-shot request path
    // matches snapshot-handler's convention.
    const reqChunks = [];
    try {
      for await (const chunk of stream.source) {
        reqChunks.push(chunk.subarray ? chunk.subarray() : chunk);
        break;
      }
    } catch (err) {
      // A requester that gave up resets its stream; that is not a handler fault.
      log.warn(`Sync: request from ${remotePeer} not read: ${err.message}`);
      return;
    }

    if (reqChunks.length === 0) {
      log.warn("Sync: received empty request");
      return;
    }

    let request;
    try {
      request = decode("SyncRequest", Buffer.concat(reqChunks));
    } catch (err) {
      log.warn(`Sync: failed to decode request: ${err.message}`);
      return;
    }

    if (request.certHashes && request.certHashes.length > 0) return _serveByHash(stream, remotePeer, request.certHashes);

    const fromRound = request.fromRound || 1;
    const latestRound = dag.getLatestRound();
    // A joiner we served a snapshot to now holds everything below fromRound.
    if (typeof onCertSyncRequest === "function") {
      try { onCertSyncRequest(remotePeer, fromRound); } catch { /* bookkeeping only */ }
    }

    log.info(`Sync: peer requested from round ${fromRound} (we have ${latestRound})`);

    // §2 cert GC interaction: if the joiner asks from a round we've already
    // pruned, cert replay would break on the first parent reference into the
    // pruned range. Respond with a header carrying snapshot_required and no
    // cert frames; joiner falls back to §14 snapshot sync.
    let earliestRound = 1;
    try {
      const e = dag.getEarliestCertRound();
      if (e > 0) earliestRound = e;
    } catch { /* earliestRound stays 1 */ }

    const currentMerkleRoot = merkleRoot();
    const snapshotRequired = fromRound < earliestRound;
    if (snapshotRequired) {
      log.info(`Sync: peer requested round ${fromRound} below GC horizon (earliest=${earliestRound}); signaling snapshot_required`);
      await _sendFramedResponse(stream, remotePeer, {
        header: {
          fromRound, toRound: fromRound, latestRound,
          merkleRoot: hexToBytes(currentMerkleRoot),
          snapshotRequired: true,
          earliestAvailableRound: earliestRound,
        },
        certsGenerator: null,
        footer: { certCount: 0, merkleRoot: hexToBytes(currentMerkleRoot) },
      });
      return;
    }

    // Happy path: stream header + one frame per cert + footer. Memory
    // consumption on the sender is bounded by a single Certificate's
    // protobuf encoding (few KB), not by total cert count.
    let certsSent = 0;
    // A long tail over a thin link is a bulk transfer like a snapshot: the
    // joiner's pings queue behind it, so liveness verdicts on it stand down.
    const startedAt = nowMs();
    _servesInFlight.set(remotePeer, (_servesInFlight.get(remotePeer) || 0) + 1);
    let delivered = false;
    try {
      delivered = await _sendFramedResponse(stream, remotePeer, {
        header: {
          fromRound, toRound: latestRound, latestRound,
          merkleRoot: hexToBytes(currentMerkleRoot),
          snapshotRequired: false,
          earliestAvailableRound: earliestRound,
        },
        certsGenerator: function* () {
          for (let r = fromRound; r <= latestRound; r++) {
            let certs;
            try { certs = dag.getCertificatesByRound(r); }
            catch (err) {
              log.warn(`Sync: failed to read round ${r}: ${err.message}`);
              continue;
            }
            for (const cert of certs) {
              yield cert;
              certsSent++;
            }
          }
        },
        // Footer is computed lazily so certsSent reflects actual emission.
        footer: () => ({ certCount: certsSent, merkleRoot: hexToBytes(currentMerkleRoot) }),
      });
      if (delivered) log.info(`Sync: sent ${certsSent} certificates (rounds ${fromRound}-${latestRound})`);
    } finally {
      const left = _servesInFlight.get(remotePeer) - 1;
      if (left > 0) _servesInFlight.set(remotePeer, left);
      else _servesInFlight.delete(remotePeer);
      if (delivered) {
        // "sent" is handed to the kernel; keep standing down while the tail drains at this serve's rate.
        const rate = (certsSent * 8192) / Math.max(1, nowMs() - startedAt);
        const drainMs = Math.min(SNAPSHOT_SERVE.DRAIN_GRACE_MAX_MS,
          Math.max(SNAPSHOT_SERVE.DRAIN_GRACE_MIN_MS, SNAPSHOT_SERVE.INFLIGHT_BOUND_BYTES / Math.max(rate, 1e-6)));
        _serving.set(remotePeer, nowMs() + drainMs);
      } else {
        // The reader reset the stream or stopped reading: nothing is draining to it.
        _serving.delete(remotePeer);
      }
    }
  }

  /** Answer a request by hash: those of the certificates that are here, up to FETCH_SERVE_BYTES. */
  async function _serveByHash(stream, remotePeer, hashes) {
    let certsSent = 0;
    await _sendFramedResponse(stream, remotePeer, {
      header: { latestRound: dag.getLatestRound() },
      certsGenerator: function* () {
        let left = FETCH_SERVE_BYTES;
        for (const h of hashes.slice(0, FETCH_MAX_HASHES)) {
          const cert = dag.getCertificate(bytesToHex(h));
          if (!cert) continue;
          left -= encode("Certificate", serializeCertificate(cert)).length;
          if (left < 0 && certsSent > 0) return;
          certsSent++;
          yield cert;
        }
      },
      footer: () => ({ certCount: certsSent }),
    });
  }

  /**
   * Ask a peer for certificates by hash. Returns them encoded and unchecked, as gossip brings them:
   * the caller hands them to the same handler. Bounded in bytes and in time, whatever the peer does.
   */
  async function fetchCertificates(peerId, hashes, fromRound) {
    let stream = null;
    let over = false;
    let timer;
    const abort = new AbortController();
    let whole = false;
    // A plain close never tells the sender to stop; the reset does.
    const close = () => {
      if (!stream) return;
      if (!whole) return _abortStream(stream, new Error("certificate request ended"));
      try { stream.close(); } catch { /* ignore */ }
    };
    const read = async () => {
      stream = await network.openStream(peerId, SYNC_PROTOCOL, { signal: abort.signal });
      if (over) return close();
      await stream.sink([encode("SyncRequest", { fromRound, certHashes: hashes.slice(0, FETCH_MAX_HASHES).map(hexToBytes) })]);
      const chunks = [];
      let total = 0;
      for await (const chunk of stream.source) {
        if (over) return;
        const c = chunk.subarray ? chunk.subarray() : chunk;
        total += c.length;
        if (total > FETCH_MAX_BYTES) throw new Error(`answer exceeds ${FETCH_MAX_BYTES} bytes`);
        chunks.push(c);
      }
      whole = true;
      return parseLengthPrefixedFrames(Buffer.concat(chunks), Math.min(hashes.length, FETCH_MAX_HASHES) + 2).slice(1, -1);
    };
    const reading = read();
    reading.catch(() => { /* seen by the race, or too late */ });
    try {
      return await Promise.race([reading, new Promise((_resolve, reject) => {
        timer = setTimeout(() => reject(new Error(`no whole answer in ${FETCH_TIMEOUT_MS} ms`)), FETCH_TIMEOUT_MS);
      })]) || [];
    } finally {
      over = true;
      clearTimeout(timer);
      abort.abort();
      close();
    }
  }

  /**
   * Emit a framed sync response: header + optional cert-stream + footer.
   * Pulled out of _handleIncomingSync to keep the request-handling flow
   * readable and to make the frame sequence easy to test in isolation.
   *
   * @param stream                      libp2p stream
   * @param remotePeer                  peer ID for logging
   * @param opts.header                 SyncResponseHeader payload (camelCase field names)
   * @param opts.certsGenerator         optional generator<Certificate> — null if snapshot_required/error
   * @param opts.footer                 SyncResponseFooter payload, or () => payload for lazy construction
   */
  async function _sendFramedResponse(stream, remotePeer, { header, certsGenerator, footer }) {
    // A reader that stops reading never frees the send window, so sink() would wait for
    // ever and keep isServingTo true, holding off this peer's transport rebuild.
    const stallMs = CONSENSUS.SYNC_TOTAL_TIMEOUT_MS;
    let stalled = false;
    let stallTimer = null;
    // Aborting a stream whose connection already died need not settle a pending sink().
    let giveUp;
    const abandoned = new Promise((_, reject) => { giveUp = reject; });
    abandoned.catch(() => { });
    const armStall = () => {
      clearTimeout(stallTimer);
      stallTimer = setTimeout(() => {
        stalled = true;
        const err = new Error(`no frame taken for ${stallMs}ms`);
        _abortStream(stream, err);
        giveUp(err);
      }, stallMs);
      stallTimer.unref?.();
    };
    armStall();
    try {
      await Promise.race([stream.sink((async function* () {
        yield frame(encode("SyncResponseHeader", header));
        armStall();

        if (typeof certsGenerator === "function") {
          for (const cert of certsGenerator()) {
            yield frame(encode("Certificate", serializeCertificate(cert)));
            armStall();
          }
        }

        const footerPayload = typeof footer === "function" ? footer() : footer;
        yield frame(encode("SyncResponseFooter", footerPayload));
      })()), abandoned]);
      return true;
    } catch (err) {
      log.warn(`Sync: stream write ${stalled ? "stalled" : "failed"} to ${remotePeer}: ${err.message}`);
      return false;
    } finally {
      clearTimeout(stallTimer);
    }
  }

  const _pulls = new Set();   // pulls still running

  /**
   * Request sync from a peer — pull certificates we're missing.
   *
   * @param {string} peerId               Remote peer ID
   * @param {Object} [opts]
   * @param {number} [opts.fromRound]     Override start round. Defaults to
   *   `dag.getLatestRound() + 1` (pull everything newer than our DAG). Callers
   *   who installed state via §14 snapshot sync pass `snapRound + 1` so we
   *   only fetch the catch-up gap instead of the whole chain from round 1.
   * @returns {Promise<{ imported: number, fromRound: number, toRound: number, peerLatestRound: number }>}
   */
  async function syncFromPeer(peerId, opts = {}) {
    const pull = { startedAt: nowMs() };
    _pulls.add(pull);
    try { return await _pullFromPeer(peerId, opts); }
    finally { _pulls.delete(pull); }
  }

  /** Start time (ms) of the oldest pull still running, 0 when there is none. */
  function oldestPullAt() {
    let at = 0;
    for (const p of _pulls) if (!at || p.startedAt < at) at = p.startedAt;
    return at;
  }

  async function _pullFromPeer(peerId, {
    fromRound: overrideFromRound,
    totalTimeoutMs: overrideTimeoutMs,
    maxResponseBytes: overrideMaxBytes,
  } = {}) {
    if (!network) throw new Error("No network node");

    const fromRound = overrideFromRound != null ? overrideFromRound : dag.getLatestRound() + 1;
    log.info(`Sync: requesting from peer ${peerId.slice(0, 12)}... from round ${fromRound}`);

    let stream;
    try {
      // Bounded like the read: a hung open on a congested link must not dangle.
      const openTimeoutMs = overrideTimeoutMs != null ? overrideTimeoutMs : CONSENSUS.SYNC_TOTAL_TIMEOUT_MS;
      const openAbort = new AbortController();
      const openTimer = setTimeout(() => openAbort.abort(), openTimeoutMs);
      try {
        stream = await network.openStream(peerId, SYNC_PROTOCOL, { signal: openAbort.signal });
      } finally {
        clearTimeout(openTimer);
      }
    } catch (err) {
      throw new Error(`Sync: failed to open stream to ${peerId.slice(0, 12)}: ${err.message}`);
    }

    // Send SyncRequest
    const request = encode("SyncRequest", {
      fromRound,
      toRound: 0, // 0 = latest
      merkleRoot: hexToBytes(merkleRoot()),
      batchSize: CONSENSUS.SYNC_BATCH_SIZE,
    });

    try {
      // Write request
      try { await stream.sink([request]); } catch (err) { throw new Error(`Failed to send sync request: ${err.message}`); }

      // Read framed response: [Header][Cert]*[Footer]
      //
      // Safety limits:
      //   - Per-frame cap enforced by parseLengthPrefixedFrames (16 MB,
      //     from NETWORK.SNAPSHOT_MAX_FRAME_BYTES) — hostile peer can't
      //     send one giant frame.
      //   - Total-bytes cap enforced inline (CONSENSUS.SYNC_MAX_RESPONSE_BYTES,
      //     default 1 GB) — hostile peer can't drip-feed infinite small
      //     frames until our heap dies.
      //   - Overall timeout wraps the whole read via Promise.race
      //     (CONSENSUS.SYNC_TOTAL_TIMEOUT_MS, default 30s) — hanging
      //     peer can't block the caller forever.
      // Constants default to genesis values but can be overridden per-call
      // for tests and ops-emergency shrinks (e.g. tightening the cap while
      // investigating a runaway sync from a misbehaving peer). Tests use
      // small values to exercise the cap/timeout paths in <1s.
      const maxResponseBytes = overrideMaxBytes != null ? overrideMaxBytes : CONSENSUS.SYNC_MAX_RESPONSE_BYTES;
      const totalTimeoutMs = overrideTimeoutMs != null ? overrideTimeoutMs : CONSENSUS.SYNC_TOTAL_TIMEOUT_MS;

      // Stall timeout, re-armed per chunk: a thin link needs minutes for a
      // long cert tail, only zero progress for totalTimeoutMs is a hang.
      let timeoutHandle;
      let rejectStall;
      const timeoutPromise = new Promise((_resolve, reject) => { rejectStall = reject; });
      timeoutPromise.catch(() => { /* observed via the race below */ });
      const armStall = () => {
        clearTimeout(timeoutHandle);
        timeoutHandle = setTimeout(() => {
          const err = new Error(`sync stalled, no bytes for ${totalTimeoutMs}ms`);
          _abortStream(stream, err);   // also ends the for-await below
          rejectStall(err);
        }, totalTimeoutMs);
      };
      armStall();

      const readPromise = (async () => {
        const chunks = [];
        let total = 0;
        for await (const chunk of stream.source) {
          const c = chunk.subarray ? chunk.subarray() : chunk;
          total += c.length;
          if (total > maxResponseBytes) {
            throw new Error(`response exceeded max bytes: ${total} > ${maxResponseBytes}`);
          }
          chunks.push(c);
          armStall();
        }
        return chunks;
      })();

      let chunks;
      try {
        chunks = await Promise.race([readPromise, timeoutPromise]);
      } catch (err) {
        clearTimeout(timeoutHandle);
        // A plain close never tells the sender to stop; the reset does.
        _abortStream(stream, err);
        log.warn(`Sync: read failed from ${peerId.slice(0, 12)}: ${err.message}`);
        return { imported: 0, fromRound, toRound: fromRound, peerLatestRound: 0 };
      }
      clearTimeout(timeoutHandle);

      if (chunks.length === 0) {
        log.warn(`Sync: empty response from peer ${peerId.slice(0, 12)}`);
        return { imported: 0, fromRound, toRound: fromRound, peerLatestRound: 0 };
      }

      let frames;
      try {
        const all = Buffer.concat(chunks);
        frames = parseLengthPrefixedFrames(all, SYNC_FRAMES_BASE + Math.floor(all.length / SYNC_FRAME_MIN_BYTES));
      } catch (err) {
        log.warn(`Sync: framing parse failed from ${peerId.slice(0, 12)}: ${err.message}`);
        return { imported: 0, fromRound, toRound: fromRound, peerLatestRound: 0 };
      }

      if (frames.length < 2) {
        log.warn(`Sync: response missing header+footer (got ${frames.length} frames)`);
        return { imported: 0, fromRound, toRound: fromRound, peerLatestRound: 0 };
      }

      // Decode header.
      let header;
      try { header = decode("SyncResponseHeader", frames[0]); }
      catch (err) {
        log.warn(`Sync: header decode failed: ${err.message}`);
        return { imported: 0, fromRound, toRound: fromRound, peerLatestRound: 0 };
      }

      if (header.error) {
        log.warn(`Sync: peer ${peerId.slice(0, 12)} returned error: ${header.error}`);
        return { imported: 0, fromRound, toRound: fromRound, peerLatestRound: Number(header.latestRound || 0), error: header.error };
      }

      const peerLatestRound = Number(header.latestRound || 0);

      // §2 cert GC: peer can't serve our requested range because it's
      // below their GC horizon. Joiner falls back to §14 snapshot sync.
      if (header.snapshotRequired) {
        log.info(`Sync: peer ${peerId.slice(0, 12)} signals snapshot_required (earliest available: ${Number(header.earliestAvailableRound || 0)}); falling back to snapshot sync`);
        return {
          imported: 0,
          fromRound,
          toRound: fromRound,
          peerLatestRound,
          snapshotRequired: true,
          earliestAvailableRound: Number(header.earliestAvailableRound || 0),
        };
      }

      // Decode footer (always the last frame). Everything between header
      // and footer should be Certificate frames.
      let footer;
      try { footer = decode("SyncResponseFooter", frames[frames.length - 1]); }
      catch (err) {
        log.warn(`Sync: footer decode failed: ${err.message}`);
        return { imported: 0, fromRound, toRound: fromRound, peerLatestRound };
      }

      const certFrames = frames.slice(1, -1);
      const declaredCount = Number(footer.certCount || 0);
      if (declaredCount !== certFrames.length) {
        // Silent-truncation guard: if the peer's footer disagrees with
        // what we received, something ate frames on the wire. Reject
        // the whole response rather than import a partial set.
        log.warn(`Sync: cert count mismatch from ${peerId.slice(0, 12)} — footer says ${declaredCount}, received ${certFrames.length}`);
        return { imported: 0, fromRound, toRound: fromRound, peerLatestRound };
      }

      let imported = 0;
      let rejected = 0;
      let maxRound = fromRound;
      const importedHashes = [];
      const importedTxs = [];
      // Decode, then check every new certificate (in parallel on the crypto
      // pool) before any is stored; store in the peer's order.
      const decoded = [];
      for (const certFrame of certFrames) {
        try {
          const unreadable = messageProblem("Certificate", certFrame);
          if (unreadable) throw new Error(`it ${unreadable}`);
          const cert = deserializeCertificate(decode("Certificate", certFrame));
          if (cert && cert.hash && !dag.getCertificate(cert.hash)) decoded.push(cert);
        } catch (err) {
          log.warn(`Sync: failed to decode certificate: ${err.message}`);
        }
      }
      const verdicts = typeof verifyCert === "function"
        ? await Promise.all(decoded.map(c => verifyCert(c).catch(err => ({ valid: false, error: err.message }))))
        : decoded.map(() => ({ valid: true }));
      for (let i = 0; i < decoded.length; i++) {
        const cert = decoded[i];
        if (!verdicts[i] || !verdicts[i].valid) {
          rejected++;
          _syncMetrics.certs_rejected++;
          log.warn(`Sync: refused certificate ${cert.hash.slice(0, 16)} (round ${cert.round}, author ${String(cert.author_node_id || "").slice(-8)}) from ${peerId.slice(0, 12)}: ${(verdicts[i] && verdicts[i].error) || "check failed"}`);
          continue;
        }
        // Rules that read the DAG (the parent quorum) run here, in the peer's
        // round order, so parents stored earlier in this response count.
        const refusal = typeof admitCert === "function" ? admitCert(cert) : null;
        if (refusal) {
          rejected++;
          _syncMetrics.certs_rejected++;
          log.warn(`Sync: refused certificate ${cert.hash.slice(0, 16)} (round ${cert.round}) from ${peerId.slice(0, 12)}: ${refusal}`);
          continue;
        }
        try {
          if (!dag.getCertificate(cert.hash)) {
            dag.saveCertificate(cert);
            imported++;
            importedHashes.push(cert.hash);
            if (Array.isArray(cert.batch?.txs)) importedTxs.push(...cert.batch.txs);
            if (cert.round > maxRound) maxRound = cert.round;
          }
        } catch (err) {
          log.warn(`Sync: failed to import certificate: ${err.message}`);
        }
      }

      // Incremental: add the imported leaves in one batch (sorted inserts + mark
      // dirty); the recompute defers to the next root() read.
      if (importedHashes.length > 0) _merkle.addBatch(importedHashes);

      log.info(`Sync: imported ${imported}/${certFrames.length} certificates${rejected ? `, refused ${rejected}` : ""} (up to round ${maxRound}, peer latest: ${peerLatestRound})`);
      // Pool-verify the imported txs BEFORE driving commit: catch-up replay
      // never passes batch arrival, and an unmarked backlog would pay full
      // sync verify inside the commit task (the restart/catch-up stall case).
      if (typeof preVerifyTxs === "function" && importedTxs.length > 0) {
        try { await preVerifyTxs(importedTxs); }
        catch (err) { log.warn(`Sync: pre-verify of imported txs failed: ${err.message}`); }
      }
      // Drive bullshark to commit up to the peer's frontier (gossip certs commit
      // via onCertSaved, synced ones don't). Drive even when imported is 0: a
      // behind node that already holds the certs must still advance committed.
      if (typeof onCertsImported === "function" && peerLatestRound > 0) {
        try { onCertsImported(Math.max(maxRound, peerLatestRound)); }
        catch (err) { log.warn(`Sync: onCertsImported failed: ${err.message}`); }
      }
      return { imported, fromRound, toRound: maxRound, peerLatestRound };
    } catch (err) {
      throw new Error(`Sync stream error with ${peerId.slice(0, 12)}: ${err.message}`);
    } finally {
      try { stream.close(); } catch { /* ignore */ }
    }
  }

  // Cert wire-format ser/de imported from ../consensus/certificate-codec
  // (single source of truth, shared with narwhal.js).

  return {
    isServingTo,
    registerProtocol,
    syncFromPeer,
    fetchCertificates,
    oldestPullAt,
    onCertificateCommitted,
    onCertsPruned,
    merkleRoot,
    merkleTree: () => _merkle,
    stats: () => ({ ..._syncMetrics }),
    SYNC_PROTOCOL,
    // Exposed for tests and for ops replay: run the server-side handler
    // against an arbitrary stream pair. Production paths always reach it
    // via libp2p's handle() callback installed in registerProtocol.
    handleIncomingSync: _handleIncomingSync,
  };
}

function _abortStream(stream, err) {
  try {
    if (typeof stream.abort === "function") stream.abort(err);
    else if (typeof stream.close === "function") stream.close();
  } catch { /* ignore */ }
}

module.exports = { createSyncHandler };
