/**
 * @file @tip-protocol/node/src/network/node.js
 * @description libp2p network node for TIP consensus.
 *
 * Creates and configures the P2P node:
 *   - TCP transport + Noise encryption + Yamux multiplexing
 *   - GossipSub pub/sub (certificate + mempool + consensus topics)
 *   - GossipSub DirectPeers: authorized federation peers are added to the
 *     pubsub direct set on handshake complete, forcing a full mesh among
 *     committee members. Bypasses random mesh selection and score-based
 *     prune so consensus messages reach every peer on the fastest path.
 *   - mDNS (local) + Bootstrap (remote) peer discovery
 *   - TIP Handshake for mutual node authentication (see handshake.js)
 *   - Per-peer rate limiting on GossipSub messages (see rate-limiter.js)
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const { CONSENSUS, NETWORK } = require("../../../shared/protocol-constants");
const { nowMs } = require("../../../shared/time");
const { createChannelHealth } = require("./channel-health");
const { createOutboundBacklog } = require("./outbound-backlog");
const { loadP2pKey, _writeAtomic } = require("./p2p-key-store");
const { encode, decode, bytesToHex, hexToBytes } = require("./proto");
const { signBinding, createBindingStore } = require("./p2p-bindings");
const { GENESIS_CHAIN_ID, getGenesisHash } = require("../genesis");
const { handleIncoming, handleIncomingV2, initiate, unauthorizedPeers, HANDSHAKE_V2_PROTOCOL } = require("./handshake");
const { eventLoopMonitor } = require("../lib/event-loop-monitor");
const { createRateLimiter } = require("./rate-limiter");
const { createDirectPeersManager, makeAuthorizationWrapper } = require("./direct-peers");
const { buildKnownPeers, buildPeerEntry, broadcastAnnounce, registerAnnounceHandler } = require("./peer-discovery");
const { createBootstrapReconnect } = require("./bootstrap-reconnect");
const { createRegisteredAuthors, createGossipValidator, withStaleFilter, makeSeenForgetter, checkGossipsubInternals } = require("./gossip-trust");
const { installGossipStreamGate } = require("./gossip-stream-gate");
const { deriveP2pPeerId } = require("./peer-key");
const { createConnectionTrust } = require("./connection-trust");
const fs = require("fs");
const path = require("path");
const { getLogger } = require("../logger");

const log = getLogger("tip.network");

/**
 * libp2p is ESM-only. Loaded once via dynamic import(), cached for reuse.
 */
let _lib = null;
async function loadLibp2p() {
  if (_lib) return _lib;
  const mods = await Promise.all([
    import("libp2p"),
    import("@libp2p/tcp"),
    import("@chainsafe/libp2p-noise"),
    import("@chainsafe/libp2p-yamux"),
    import("@chainsafe/libp2p-gossipsub"),
    import("@libp2p/identify"),
    import("@libp2p/mdns"),
    import("@libp2p/bootstrap"),
    import("@libp2p/peer-id"),
  ]);
  _lib = {
    createLibp2p: mods[0].createLibp2p,
    tcp: mods[1].tcp,
    noise: mods[2].noise,
    yamux: mods[3].yamux,
    gossipsub: mods[4].gossipsub,
    identify: mods[5].identify,
    mdns: mods[6].mdns,
    bootstrapDiscovery: mods[7].bootstrap,
    peerIdFromString: mods[8].peerIdFromString,
  };
  return _lib;
}

// gossipsub app-specific score for a connection without a completed TIP
// handshake. Weighted by the default appSpecificWeight (10) it gives -60:
// below publishThreshold (-50), above graylistThreshold (-80).
const UNAUTHORIZED_APP_SCORE = -6;

// When the peer with the lower id should start the handshake but has not,
// start it ourselves after these delays.
const HANDSHAKE_FALLBACK_DELAYS_MS = Object.freeze([500, 2000, 6000]);

// GossipSub topic names
const TOPICS = Object.freeze({
  CERTIFICATES: "tip/certificates",
  MEMPOOL: "tip/mempool",
  CONSENSUS: "tip/consensus",
  // Signed node-id -> peer-id bindings (p2p-bindings.js).
  P2P_BINDINGS: "tip/p2p-bindings",
});

// Direct-stream RPC protocol for committee-rotation coordination. Replaces
// the gossipsub tip/rotation-coordination topic that empirically dropped
// large RotationProposal messages on cold meshes (live observed 2026-05-04
// rotation 13 halt). Each proposal/sig is sent via a one-shot stream over
// the existing TCP/QUIC connection between authorized peers — no mesh, no
// scoring, no topic warmth required.
const ROTATION_COORD_PROTOCOL = "/tip/rotation-coord/1.0.0";
// All known node-id -> peer-id bindings, pushed once to a newly trusted peer.
const BINDINGS_SYNC_PROTOCOL = "/tip/p2p-bindings/1.0.0";
const BINDINGS_SYNC_MAX_BYTES = 4 * 1024 * 1024;
// Pull-repair: a node below quorum FETCHES the 2f+1-signed rotation tx from a
// peer that has it (request/response), riding the answer-direction that survives
// a broken outbound push. The coord protocol above is push-only.
const ROTATION_REPAIR_PROTOCOL = "/tip/rotation-repair/1.0.0";
// Direct-stream protocol for BatchAck delivery (Issue #46 structural fix).
// Acks are point-to-point — only the batch author needs them — so gossipsub
// fanout is pure overhead and stale mesh edges cause silent drops (Issue #13).
// Each ack is sent as a one-shot stream to the author's libp2p peer ID over
// the existing authenticated connection. TCP delivery is deterministic: drops
// surface as stream errors, not silent stalls. Batches + certs stay on gossipsub
// (multi-recipient, gossipsub fanout is the right primitive for broadcast).
const CONSENSUS_ACK_PROTOCOL = "/tip/consensus-ack/1.0.0";
// Explicit ack-request protocol (#48): A asks B for B's cached ack for a
// specific batch without re-broadcasting the whole batch. Single round-trip:
// A writes batchHashHex → B looks up its cached ack → B writes ackBuf (or
// empty if not cached). ~1 KB per exchange vs potentially MBs for batch rebroadcast.
const CONSENSUS_ACK_REQUEST_PROTOCOL = "/tip/consensus-ack-request/1.0.0";
// #47: Active peer-liveness probe. Short-lived request/response stream that
// fires every ~5s between each authorized peer pair. Pong carries the
// responder's committed_round + state_merkle_root + join_state so anti-entropy
// gets a free state update without a separate /sync-status round-trip.
// Two consecutive missed heartbeats (10s) = peer suspect.
const HEARTBEAT_PROTOCOL = "/tip/heartbeat/1.0.0";

/**
 * Create and start a libp2p network node.
 *
 * @param {Object} options
 * @param {number}   options.port            TCP listen port (default: 4001)
 * @param {Array}    options.bootstrapPeers  Multiaddrs of known peers
 * @param {boolean}  options.enableMdns      Enable mDNS local discovery
 * @param {string}   options.nodeId          This node's TIP node ID (tip://node/...)
 * @param {string}   options.nodePrivateKey  ML-DSA-65 private key for signing
 * @param {Function} options.getNodeKey      (nodeId) => publicKey from registry
 * @param {Function} options.getLatestRound  () => current consensus round
 * @param {Function} options.getMerkleRoot   () => current merkle root hex
 * @returns {Promise<Object>} Network node interface
 */
async function createNetworkNode(options = {}) {
  const { createLibp2p, tcp, noise, yamux, gossipsub, identify, mdns, bootstrapDiscovery, peerIdFromString } = await loadLibp2p();
  const { port = 4001, bootstrapPeers = [], enableMdns = true, nodeId = null, nodePrivateKey = null, getNodeKey = () => null, getLatestRound = () => 0, getMerkleRoot = () => "", listenHost = "0.0.0.0", connectionGater, getRegisteredNodeIds, requireHandshakeV2, dataDir, p2pKeyMode, p2pKeyFile } = options;

  // State
  let _topicHandlers = {};
  const _authorizedPeers = new Map();
  let _onPeerAuthorized = null;
  let _onPeerDisconnected = null;
  let _transferGuard = null;   // (peerId) => true while a rebuild would kill a sync in flight
  let _staleGossipCheck = null;   // (topic, data) => true for a message consensus drops as stale

  // Cumulative connection-churn counters. Gauges (current peer count) alias
  // through sub-scrape flaps; these survive so rate() exposes the flap itself.
  const _netMetrics = {
    connects: 0, disconnects: 0, conn_closes: 0,
    handshakes_initiated: 0, rehandshakes: 0, fast_reauths: 0, force_redials: 0,
    backlog_disconnects: 0,
    // Gossip delivered by an authorized neighbor that is not the message's
    // author: the mesh carried it across a missing direct link, or a relayed
    // copy beat the direct one. Low in a full mesh; steady where a link is
    // missing.
    gossip_relayed: 0,
    // Gossip refused because the connection that delivered it never completed
    // the TIP handshake.
    gossip_unauthorized_source_ignored: 0,
    // Gossip refused because its author is not a registered node.
    gossip_unregistered_author_ignored: 0,
    // Late gossip consensus drops as stale anyway, not forwarded.
    gossip_stale_ignored: 0,
    // Handshakes this node started itself because the peer that should have
    // started (the lower id) had not within the fallback delay.
    handshake_fallback_initiations: 0,
    gossip_forget_failures: 0,
    // Second connections refused for an authorized peer id, and dead trusted
    // connections replaced by a newcomer that then had to handshake.
    duplicate_connections_denied: 0,
    gossip_streams_moved: 0,
    // Secret network keys and bindings (p2p-key-store.js, p2p-bindings.js).
    p2p_key_secret: 0,
    p2p_bindings_rejected: 0,
    p2p_bindings_published: 0,
    // Connections of an authorized peer that slipped past the gater (late
    // upgrade) and were closed; gossip streams recreated by the self-heal.
    stray_connections_closed: 0,
    gossip_streams_healed: 0,
    gossip_streams_parked: 0,
    gossip_streams_refused: 0,
    gossip_stream_gate: 0,
    stale_connections_replaced: 0,
    // Handshake versions: when v1 completions stay at 0 on every node, set
    // TIP_HANDSHAKE_REQUIRE_V2=true network-wide.
    handshakes_v2_completed: 0,
    handshakes_v1_completed: 0,
    handshakes_v1_refused: 0,
    handshake_busy_replies: 0,
    gossipsub_internals_ok: 1,
  };
  const _relayedByAuthor = new Map();   // author peerId -> relayed messages accepted
  // Per-peer outbound-delivery health + force-redial decision (transport auto-heal).
  const _channelHealth = createChannelHealth({
    healThreshold: CONSENSUS.CHANNEL_HEAL_FAIL_THRESHOLD,
    healCooldownMs: CONSENSUS.CHANNEL_HEAL_COOLDOWN_MS,
  });
  // Gossip queued per peer, sampled on the peer-health tick (see checkOutboundBacklog).
  const _outboundBacklog = createOutboundBacklog({
    limitBytes: CONSENSUS.GOSSIP_MAX_OUTBOUND_BUFFER_BYTES,
    strikes: CONSENSUS.GOSSIP_BACKLOG_DISCONNECT_STRIKES,
  });

  // Deterministic peer id from the TIP node id (see peer-key.js); the same node
  // id yields the same libp2p peer id across restarts.
  let privateKey;
  let _keyMode = "derived";
  if (nodeId) {
    const loaded = await loadP2pKey({ nodeId, mode: p2pKeyMode, keyFile: p2pKeyFile, dataDir });
    privateKey = loaded.privateKey;
    _keyMode = loaded.mode;
    log.info(loaded.mode === "secret"
      ? `Peer ID from the node's secret network key${loaded.created ? " (created now)" : ""}`
      : `Peer ID derived from TIP node ID: ${nodeId}`);
  }


  // Peer discovery
  const peerDiscovery = [];
  if (enableMdns) peerDiscovery.push(mdns());
  if (bootstrapPeers.length > 0) {
    log.info(`Bootstrap peers: ${bootstrapPeers.join(", ")}`);
    // Entries without /p2p/<id> are dialed by our reconnect manager only, so a
    // peer can change its network key without every peer list changing.
    const withIds = bootstrapPeers.filter((a) => /\/p2p\//.test(a));
    if (withIds.length > 0) peerDiscovery.push(bootstrapDiscovery({ list: withIds }));
  } else {
    log.warn("No bootstrap peers configured — discovery via mDNS only");
  }

  // Announce public IP if set (required for Docker / NAT deployments)
  const publicIp = process.env.TIP_PUBLIC_IP;
  const announceAddrs = publicIp ? [`/ip4/${publicIp}/tcp/${port}`] : [];

  // Trust is bound to the connection a handshake ran on (connection-trust.js).
  let _nodeRef = null;
  const connectionTrust = createConnectionTrust({ getNode: () => _nodeRef, authorizedPeers: _authorizedPeers, metrics: _netMetrics, log });
  const _userGater = connectionGater || {};
  const gater = {
    ..._userGater,
    denyInboundEncryptedConnection: async (peerId, maConn) =>
      (_userGater.denyInboundEncryptedConnection ? await _userGater.denyInboundEncryptedConnection(peerId, maConn) : false)
      || connectionTrust.gater.denyInboundEncryptedConnection(peerId),
    denyOutboundEncryptedConnection: async (peerId, maConn) =>
      (_userGater.denyOutboundEncryptedConnection ? await _userGater.denyOutboundEncryptedConnection(peerId, maConn) : false)
      || connectionTrust.gater.denyOutboundEncryptedConnection(peerId),
    denyInboundUpgradedConnection: async (peerId, maConn) =>
      (_userGater.denyInboundUpgradedConnection ? await _userGater.denyInboundUpgradedConnection(peerId, maConn) : false)
      || connectionTrust.gater.denyInboundUpgradedConnection(peerId),
    denyOutboundUpgradedConnection: async (peerId, maConn) =>
      (_userGater.denyOutboundUpgradedConnection ? await _userGater.denyOutboundUpgradedConnection(peerId, maConn) : false)
      || connectionTrust.gater.denyOutboundUpgradedConnection(peerId),
  };

  // Node ids that completed handshake v2 with us, kept across restarts so the
  // v1 refusal for them survives a redeploy.
  const _v2SeenFile = dataDir ? path.join(dataDir, "handshake-v2-nodes.json") : null;
  const _v2SeenNodes = new Set();
  if (_v2SeenFile) {
    try { for (const id of JSON.parse(fs.readFileSync(_v2SeenFile, "utf8"))) if (typeof id === "string") _v2SeenNodes.add(id); } catch { /* first run */ }
  }
  let _v2SaveTimer = null;
  function _saveV2Seen() {
    if (!_v2SeenFile) return;
    try { _writeAtomic(_v2SeenFile, Buffer.from(JSON.stringify([..._v2SeenNodes].sort()))); } catch (err) { log.warn(`could not save handshake v2 peers: ${err.message}`); }
  }
  function _noteV2Seen(nodeId) {
    if (!_v2SeenFile || !nodeId) return;
    if (_v2SaveTimer) return;
    _v2SaveTimer = setTimeout(() => {
      _v2SaveTimer = null;
      _saveV2Seen();
    }, 2000);
    if (_v2SaveTimer.unref) _v2SaveTimer.unref();
  }

  // Create libp2p node — allow all connections at TCP level,
  // authorization happens via TIP handshake protocol after connect.
  const node = await createLibp2p({
    privateKey,
    addresses: {
      listen: [`/ip4/${listenHost}/tcp/${port}`],
      announce: announceAddrs.length > 0 ? announceAddrs : undefined,
    },
    // Duplicate-connection refusal (always) plus, in simulations only, a
    // gater that blocks chosen links the way a home router does.
    connectionGater: gater,
    transports: [tcp()],
    connectionEncrypters: [noise()],
    streamMuxers: [yamux()],
    peerDiscovery,
    // Raise libp2p's ping-timeout floor so a brief event-loop stall doesn't abort
    // a healthy committee connection (default floor is 5s; stalls can exceed it).
    connectionManager: {
      // A negotiation reply rides the peer's egress queue; right after a bulk
      // transfer that is tens of seconds, and libp2p's 10s default failed every open.
      inboundStreamProtocolNegotiationTimeout: CONSENSUS.STREAM_NEGOTIATION_TIMEOUT_MS,
      outboundStreamProtocolNegotiationTimeout: CONSENSUS.STREAM_NEGOTIATION_TIMEOUT_MS,
    },
    connectionMonitor: {
      pingTimeout: { minTimeout: CONSENSUS.CONNECTION_MONITOR_PING_TIMEOUT_FLOOR_MS },
      // Liveness belongs to the heartbeat; a snapshot mid-install starves pings.
      abortConnectionOnPingFailure: false,
    },
    services: {
      identify: identify(),
      pubsub: gossipsub({
        emitSelf: false,
        allowPublishToZeroTopicPeers: true,
        heartbeatInterval: 700,
        // #38: enable Peer Exchange — when gossipsub prunes a peer from
        // the mesh it sends the peer a list of other peers it knows
        // (with signed peer records) so the pruned peer can re-graft
        // elsewhere. For TIP's small authorized federation this rarely
        // fires (DirectPeers keeps committee members pinned in the
        // mesh), but it's the right default and costs nothing when
        // idle. Discovery's primary mechanism remains the handshake's
        // known_peers[] field.
        doPX: true,
        // Hard cap on gossip queued for one peer; over it, messages to that
        // peer are dropped (it catches up through anti-entropy), not buffered.
        maxOutboundBufferSize: CONSENSUS.GOSSIP_MAX_OUTBOUND_BUFFER_BYTES,
        // IDONTWANT goes out before validators run, so an ignored copy could
        // tell mesh peers not to send the genuine one. The mesh is empty today
        // (authorized peers are direct, others score below zero), so this
        // costs nothing; it keeps the trap closed if the mesh is used later.
        idontwantMinDataSize: Number.MAX_SAFE_INTEGER,
        // A connection that has not completed the TIP handshake scores below
        // the publish threshold: we neither publish nor forward to it, and it
        // never joins the mesh. It stays above the graylist threshold so its
        // topic subscriptions are still recorded for when the handshake lands.
        // Authorized peers sit in the direct set, which bypasses scoring.
        // Same-IP peers are normal here (several nodes behind one router or
        // one Docker bridge), so the IP colocation penalty is off; without
        // this an unauthenticated connection could be graylisted and lose its
        // subscriptions before its handshake completes.
        scoreParams: {
          appSpecificScore: (peerIdStr) => (_authorizedPeers.has(peerIdStr) ? 0 : UNAUTHORIZED_APP_SCORE),
          IPColocationFactorWeight: 0,
        },
      }),
    },
  });

  _nodeRef = node;
  _netMetrics.p2p_key_secret = _keyMode === "secret" ? 1 : 0;
  await node.start();
  log.info(`libp2p node started on port ${port}`);
  log.info(`Peer ID: ${node.peerId.toString()}`);
  for (const addr of node.getMultiaddrs()) log.info(`Listening: ${addr.toString()}`);

  // Rawest flap signal: every libp2p connection teardown (incl. pre-auth),
  // counted for rate() and logged with the recent event-loop max so a drop
  // caused by a thread stall is visible as "close right after high lag".
  let streamGate = null;   // installed once gossipsub is reachable, below
  node.addEventListener("connection:close", (event) => {
    _netMetrics.conn_closes++;
    const conn = event.detail;
    if (streamGate && conn) streamGate.onConnectionClose(conn.id);
    // The connection that carried this peer's trust is gone: de-authorize now,
    // even if other connections to the same peer id remain (they must run
    // their own handshake).
    if (connectionTrust.onConnectionClose(conn)) {
      const pid = conn.remotePeer.toString();
      if (_authorizedPeers.has(pid)) {
        _authorizedPeers.delete(pid);
        directPeers.remove(pid);
        let remaining = 0;
        try { remaining = node.getConnections(conn.remotePeer).length; } catch { remaining = 0; }
        if (remaining > 0) setTimeout(() => { if (!_authorizedPeers.has(pid)) initiate(pid, ctx).catch(() => { }); }, 500).unref?.();
      }
    }
    const pid = (conn && conn.remotePeer && conn.remotePeer.toString()) || "?";
    const openedAt = conn && conn.timeline && conn.timeline.open;
    const ageMs = openedAt ? (nowMs() - openedAt) : -1;
    log.debug(`connection:close ${pid.slice(0, 16)}... dir=${conn && conn.direction} age=${ageMs}ms streams=${conn && conn.streams ? conn.streams.length : "?"} | recent event-loop max=${Math.round(eventLoopMonitor.sample().max_ms)}ms`);
  });

  // ── GossipSub + DirectPeers (needed by handshake ctx below) ────────────
  const pubsub = node.services.pubsub;
  // Gossip trust is installed before anything else can deliver messages
  // (see gossip-trust.js). The registered-author set loads further down.
  const _gossipProblems = checkGossipsubInternals(pubsub);
  _netMetrics.gossipsub_internals_ok = _gossipProblems.length === 0 ? 1 : 0;
  if (_gossipProblems.length) log.warn(`gossipsub internals changed (${_gossipProblems.join(", ")}): relayed copies may be lost after an ignored duplicate; check the gossipsub version`);
  // Inbound gossip streams reach gossipsub only from a peer's trusted
  // connection (see gossip-stream-gate.js).
  streamGate = await installGossipStreamGate({
    node, pubsub, metrics: _netMetrics,
    isAuthorized: (pid) => _authorizedPeers.has(pid),
    isBound: (pid, connId) => connectionTrust.isBound(pid, connId),
  });
  _netMetrics.gossip_stream_gate = streamGate ? 1 : 0;
  if (!streamGate) log.warn("gossipsub stream handler not found: inbound gossip streams are not gated; check the gossipsub version");
  // Node id -> peer id bindings: signed announcements from nodes on secret
  // network keys plus peer ids proven by our own v2 handshakes.
  const bindings = createBindingStore({
    chainId: GENESIS_CHAIN_ID || "tip-mainnet-v2", genesisHash: getGenesisHash(), getNodeKey,
    derivedPeerId: deriveP2pPeerId, file: dataDir ? path.join(dataDir, "p2p-bindings.json") : null,
  });
  bindings.load();
  const registeredAuthors = createRegisteredAuthors({
    getRegisteredNodeIds,
    peerIdsForNode: (id) => { if (bindings.pendingCount()) bindings.retryPending(); return bindings.peerIdsFor(id); },
  });
  const validateGossip = createGossipValidator({
    isAuthorizedSource: (pid) => _authorizedPeers.has(pid),
    authors: registeredAuthors,
    pubsub,
    onIgnored: (reason) => {
      if (reason === "unauthorized_source") _netMetrics.gossip_unauthorized_source_ignored++;
      else _netMetrics.gossip_unregistered_author_ignored++;
    },
    onForgetFailed: () => { _netMetrics.gossip_forget_failures++; },
  });
  const validateFreshGossip = withStaleFilter(validateGossip, {
    getStaleCheck: () => _staleGossipCheck,
    onStale: () => { _netMetrics.gossip_stale_ignored++; },
  });
  for (const topic of Object.values(TOPICS)) pubsub.topicValidators.set(topic, validateFreshGossip);
  // Binding announcements are checked by their ML-DSA signature, not by the
  // author list (a node announcing a new peer id is not on it yet).
  const _forgetBindingSeen = makeSeenForgetter(pubsub);
  pubsub.topicValidators.set(TOPICS.P2P_BINDINGS, async (propagationSource, msg) => {
    if (!_authorizedPeers.has(propagationSource.toString())) { _netMetrics.gossip_unauthorized_source_ignored++; return "ignore"; }
    let b;
    try {
      const m = decode("P2pBinding", msg.data);
      b = { nodeId: m.nodeId, peerId: m.peerId, issuedAt: Number(m.issuedAt), signature: bytesToHex(m.signature) };
    } catch { _netMetrics.p2p_bindings_rejected++; return "ignore"; }
    const r = bindings.add(b, { author: msg.from ? msg.from.toString() : "" });
    if (r.unknown) { _forgetBindingSeen(msg); return "ignore"; }   // registry may not know it yet
    if (!r.ok) { _netMetrics.p2p_bindings_rejected++; return "ignore"; }
    if (r.same) return "accept";                                    // what we hold: current, pass it on
    if (!r.updated) return "ignore";                                // older or too soon: not forwarded
    registeredAuthors.refresh().catch(() => { });
    return "accept";
  });
  pubsub.subscribe(TOPICS.CERTIFICATES);
  pubsub.subscribe(TOPICS.MEMPOOL);
  pubsub.subscribe(TOPICS.CONSENSUS);
  pubsub.subscribe(TOPICS.P2P_BINDINGS);
  log.info(`Subscribed to topics: ${Object.values(TOPICS).join(", ")}`);
  const directPeers = createDirectPeersManager(pubsub, log);
  // Own-binding timers; declared before the handshake context can use them.
  let _bindingTimer = null;
  let _bindingInterval = null;
  let _ownBindingCache = null;
  // Our own signed binding, re-signed every 10 minutes (sent in each v2 Hello
  // and on the bindings topic).
  function _getOwnBinding() {
    if (!nodeId || !nodePrivateKey) return null;
    if (!_ownBindingCache || nowMs() - _ownBindingCache.issuedAt > 10 * 60 * 1000) {
      _ownBindingCache = signBinding({ chainId: GENESIS_CHAIN_ID || "tip-mainnet-v2", genesisHash: getGenesisHash(), nodeId, peerId: node.peerId.toString(), privateKey: nodePrivateKey });
      bindings.add(_ownBindingCache, { now: nowMs() + 60 * 60 * 1000 });
    }
    return _ownBindingCache;
  }

  // Handshake context (shared with handshake.js functions).
  // onPeerAuthorized wires two concerns: (1) add peer to gossipsub
  // DirectPeers so consensus mesh is stable, (2) invoke the
  // consumer-registered callback. The user callback is read lazily via
  // a closure getter so late registration (after ctx construction) is
  // honored. See `makeAuthorizationWrapper` in direct-peers.js.
  const ctx = {
    node, nodeId, nodePrivateKey, getNodeKey, getLatestRound, getMerkleRoot, peerIdFromString,
    chainId: GENESIS_CHAIN_ID || "tip-mainnet-v2",
    // Genesis hash is the cryptographic network anchor. Chain_id is just a
    // label; two forks could share the same string. The hash can't collide
    // unless the entire genesis payload is identical. See issue #17.
    genesisHash: getGenesisHash(),
    handshakeProtocol: NETWORK.HANDSHAKE_PROTOCOL,
    handshakeTimeoutMs: CONSENSUS.HANDSHAKE_TIMEOUT_MS,
    authorizedPeers: _authorizedPeers,
    // Handshake v2 rollout: refuse v1 entirely once every node runs v2
    // (TIP_HANDSHAKE_REQUIRE_V2=true), and never accept v1 from a node or
    // peer that has already completed v2 with us.
    // A node on a secret key never speaks v1: a v1 hello carries no challenge
    // and could be replayed on its old derived id.
    requireV2: _keyMode === "secret" || (requireHandshakeV2 != null ? !!requireHandshakeV2 : process.env.TIP_HANDSHAKE_REQUIRE_V2 === "true"),
    v2SeenNodes: _v2SeenNodes,
    v2SeenPeers: new Set(),
    onV2Seen: _noteV2Seen,
    // A v2 handshake proved this node controls this peer id.
    onPeerProven: (provenNodeId, provenPeerId) => {
      bindings.recordProven(provenNodeId, provenPeerId);
      registeredAuthors.refresh().catch(() => { });
    },
    // v1 is never accepted for a node that has moved to a secret key.
    isMigratedNode: (n) => bindings.isMigrated(n),
    // Peer ids of registered nodes (derived, bound or proven) get the reserved handshake lane.
    isKnownNodePeer: (pid) => registeredAuthors.hasNow(pid),
    ownBinding: _getOwnBinding,
    // A Hello may carry the initiator's signed binding: valid only for the
    // claimed node and the connection's own peer id.
    acceptHelloBinding: async (m, claimedNodeId, pid) => {
      if (!m || m.nodeId !== claimedNodeId || m.peerId !== pid) return false;
      const r = bindings.add({ nodeId: m.nodeId, peerId: m.peerId, issuedAt: Number(m.issuedAt), signature: bytesToHex(m.signature) }, { author: pid });
      if (!r.ok) return false;
      if (r.updated) registeredAuthors.refresh().catch(() => { });
      return true;
    },
    shouldRefuseV1ForPeer: async (pid) => {
      let ids = [];
      try { ids = (getRegisteredNodeIds && getRegisteredNodeIds()) || []; } catch { ids = []; }
      for (const n of ids) {
        let d;
        try { d = await deriveP2pPeerId(n); } catch { continue; }
        if (d === pid) return _v2SeenNodes.has(n) || await bindings.isMigrated(n);
      }
      return true;   // not a registered node's derived id: never send it our v1 signature
    },
    bindConnection: (pid, conn) => {
      const closed = connectionTrust.bind(pid, conn);
      if (streamGate && closed >= 0) streamGate.onBound(pid, conn.id);
      // gossipsub keeps one outbound stream per peer and never replaces it
      // while the peer stays connected. If it sat on a duplicate we just
      // closed, direct gossip to this peer would silently stop; move it onto
      // the trusted connection.
      if (closed > 0) _resetGossipStream(pid, conn);
      // The peer's own outbound stream may have been displaced before we
      // bound (gossip stream spam on a pre-auth connection); heal both sides
      // soon after the bind.
      setTimeout(ensureGossipStreams, 500).unref?.();
    },
    isBoundConnection: (pid, connId) => connectionTrust.isBound(pid, connId),
    maxConcurrentV2Responses: 8,
    onHandshake: (what) => {
      if (what === "v2") _netMetrics.handshakes_v2_completed++;
      else if (what === "v1") _netMetrics.handshakes_v1_completed++;
      else if (what === "v1_refused") _netMetrics.handshakes_v1_refused++;
      else if (what === "busy") _netMetrics.handshake_busy_replies++;
    },
    // Wrap the base authorization callback to ALSO push a #48
    // forward-on-authorize announce to every other already-authorized
    // peer, so they learn about the new peer immediately (no waiting on
    // anti-entropy backstop). The new peer itself just received the full
    // known_peers list via HandshakeAck and is excluded.
    onPeerAuthorized: (() => {
      const base = makeAuthorizationWrapper(directPeers, () => _onPeerAuthorized);
      return async (newPeerId, newTipNodeId) => {
        base(newPeerId, newTipNodeId);
        registeredAuthors.refresh().catch(() => { });
        _scheduleBindingPublish();
        _pushBindings(newPeerId).catch(() => { });
        // peerStore lookup is async; wait for the entry before broadcasting.
        const entry = await buildPeerEntry(node, newPeerId, newTipNodeId, peerIdFromString);
        if (entry) broadcastAnnounce(node, _authorizedPeers, newPeerId, peerIdFromString, [entry], log);
      };
    })(),
  };

  // Register handshake protocol handler
  // At most two handshake streams per connection (both sides may start one).
  await node.handle(HANDSHAKE_V2_PROTOCOL, (args) => handleIncomingV2(args, ctx), { maxInboundStreams: 2 });
  await node.handle(ctx.handshakeProtocol, (args) => handleIncoming(args, ctx), { maxInboundStreams: 2 });
  log.info(`Registered protocol handlers: ${HANDSHAKE_V2_PROTOCOL}, ${ctx.handshakeProtocol}${ctx.requireV2 ? " (v1 refused)" : ""}`);

  // Counts chains re-armed by the isolation backstop. A non-zero value means
  // this node lost every peer with no retry pending and had to be restarted.
  let _bootstrapRearms = 0;

  // Bootstrap reconnect — event-driven retry chains. See ./bootstrap-reconnect.js.
  const bootstrapReconnect = createBootstrapReconnect({
    node, bootstrapPeers, authorizedPeers: _authorizedPeers, log,
  });
  bootstrapReconnect.start();

  // #48: forward-on-authorize push handler. Existing peers tell us about
  // newly-joined peers via /tip/peer-announce/1.0.0 — we authenticate the
  // sender (must be in authorizedPeers) then run dialKnownPeers on the
  // contents. Each newly-dialed peer still proves identity via TIP
  // handshake, so a malicious announcer can only waste dials.
  await registerAnnounceHandler({
    node,
    isAuthorizedPeer: (peerId) => _authorizedPeers.has(peerId),
    authorizedPeers: _authorizedPeers,
    ownNodeId: nodeId,
    log,
  });

  // ── Gossip trust: decided by the connection that delivered the message ──
  // A message is accepted when the neighbor that handed it to us completed the
  // TIP handshake, whoever authored it. Validation runs before gossipsub
  // forwards, so nothing from an unauthenticated connection is accepted or
  // passed on. Message content is still verified by consensus (ML-DSA on
  // every batch, ack and certificate) exactly as before.


  await registeredAuthors.start();

  // ── Message handler — rate limit + route to topic handlers
  const rateLimiter = createRateLimiter();

  pubsub.addEventListener("gossipsub:message", (event) => {
    const { propagationSource, msg } = event.detail;
    const { topic, data } = msg;
    const source = propagationSource?.toString() || "unknown";
    const peerId = msg.from?.toString() || source;

    // Validation already checked the delivering connection; the message was
    // accepted and forwarded, so process it even if that peer has since left.
    if (peerId !== source) {
      _netMetrics.gossip_relayed++;
      _relayedByAuthor.set(peerId, (_relayedByAuthor.get(peerId) || 0) + 1);
    }
    if (!rateLimiter.check(peerId)) {
      log.warn(`Rate limited peer ${peerId}: exceeded ${CONSENSUS.MAX_MSGS_PER_PEER_PER_SEC} msgs/sec`);
      return;
    }

    try {
      switch (topic) {
        case TOPICS.CERTIFICATES:
          if (_topicHandlers.onCertificate) _topicHandlers.onCertificate(data, peerId);
          break;
        case TOPICS.MEMPOOL:
          if (_topicHandlers.onMempoolTx) _topicHandlers.onMempoolTx(data, peerId);
          break;
        case TOPICS.P2P_BINDINGS:
          break;   // stored by its validator
        case TOPICS.CONSENSUS:
          if (_topicHandlers.onConsensus) _topicHandlers.onConsensus(data, peerId);
          break;
        default:
          log.debug(`Unknown topic message: ${topic}`);
      }
    } catch (err) {
      log.error(`Error handling ${topic} message from ${peerId}: ${err.message}`);
    }
  });

  // Log when a peer is discovered (before connection attempt)
  node.addEventListener("peer:discovery", (event) => {
    const peerId = event.detail.id.toString();
    const addrs = event.detail.multiaddrs?.map(ma => ma.toString()) || [];
    log.info(`Peer discovered: ${peerId.slice(0, 16)}... at ${addrs.join(", ") || "unknown"}`);
  });

  function _resetGossipStream(pid, conn) {
    try {
      const existing = pubsub.streamsOutbound && pubsub.streamsOutbound.get(pid);
      if (existing && conn.streams && conn.streams.includes(existing.rawStream)) return;   // already on the trusted connection
      if (existing) { pubsub.streamsOutbound.delete(pid); existing.close().catch(() => { }); }
      _netMetrics.gossip_streams_moved++;
      pubsub.createOutboundStream(conn.remotePeer, conn).catch(() => { });
    } catch (err) { log.debug(`gossip stream reset for ${pid.slice(0, 12)} failed: ${err.message}`); }
  }

  // Handshake fallback timers per peer, cleared on disconnect and stop.
  const _fallbackTimers = new Map();
  let _stopped = false;
  function _clearFallback(peerId) {
    const ts = _fallbackTimers.get(peerId);
    if (ts) { for (const x of ts) clearTimeout(x); _fallbackTimers.delete(peerId); }
  }

  node.addEventListener("peer:connect", (event) => {
    const remotePeerId = event.detail.toString();
    _netMetrics.connects++;
    // Every connection, reconnects included, is authorized only by the full
    // TIP handshake (ML-DSA-65 over the registry key).
    const myPeerId = node.peerId.toString();
    // Only one side initiates handshake — lower peerId goes first (deterministic)
    if (myPeerId < remotePeerId) {
      // Count only real initiations: initiate() no-ops on an already-authorized
      // peer (redundant peer:connect), so guarding here keeps the counter honest.
      if (!_authorizedPeers.has(remotePeerId)) _netMetrics.handshakes_initiated++;
      log.info(`Peer connected: ${remotePeerId.slice(0, 16)}... — initiating handshake (we are lower ID)`);
      initiate(remotePeerId, ctx);
    } else {
      log.info(`Peer connected: ${remotePeerId.slice(0, 16)}... — waiting for their handshake (they are lower ID)`);
      // If their handshake has not arrived (a dial failure, a stall, or an
      // older peer that skips it on reconnect), start it ourselves. handleIncoming
      // accepts a handshake from either side, so this is safe in any order.
      _clearFallback(remotePeerId);
      const timers = [];
      for (const delayMs of HANDSHAKE_FALLBACK_DELAYS_MS) {
        const t = setTimeout(() => {
          if (_stopped || _authorizedPeers.has(remotePeerId)) return;
          let connected = false;
          try { connected = node.getConnections(peerIdFromString(remotePeerId)).length > 0; } catch { connected = false; }
          if (!connected) return;
          _netMetrics.handshake_fallback_initiations++;
          initiate(remotePeerId, ctx).catch(() => { });
        }, delayMs);
        if (t.unref) t.unref();
        timers.push(t);
      }
      _fallbackTimers.set(remotePeerId, timers);
    }
  });

  const _disconnectsByPeer = new Map();   // who dropped, not just that we observed a drop
  node.addEventListener("peer:disconnect", (event) => {
    const remotePeerId = event.detail.toString();
    _netMetrics.disconnects++;
    const tipNodeId = _authorizedPeers.get(remotePeerId);
    const who = tipNodeId || `unauthorized:${remotePeerId.slice(0, 12)}`;
    _disconnectsByPeer.set(who, (_disconnectsByPeer.get(who) || 0) + 1);
    // De-authorize now; a reconnect runs the full handshake again, and
    // dialKnownPeers re-dials (it only dials unauthorized peers).
    _authorizedPeers.delete(remotePeerId);
    directPeers.remove(remotePeerId);
    _channelHealth.forget(remotePeerId);
    _clearFallback(remotePeerId);
    _outboundBacklog.forget(remotePeerId);
    log.info(`Peer disconnected: ${remotePeerId.slice(0, 16)}...${tipNodeId ? ` (${tipNodeId})` : ""}`);

    // If this was a bootstrap peer, restart its retry chain.
    bootstrapReconnect.onPeerDisconnect(remotePeerId);
    if (_onPeerDisconnected) _onPeerDisconnected(remotePeerId);
  });

  // Transport auto-heal: sustained one-directional send failures mean the
  // connection is half-dead (the re-handshake re-auths it but never rebuilds the
  // transport). Force-close it and re-dial a fresh one.
  async function _forceRedial(peerId) {
    if (_transferGuard && _transferGuard(peerId)) {
      log.warn(`channel-health: sends to ${peerId.slice(0, 12)} failing while a sync is in flight, not rebuilding`);
      return;
    }
    _netMetrics.force_redials++;
    log.warn(`channel-health: rebuilding transport to ${peerId.slice(0, 12)} after sustained outbound send failures`);
    try {
      const conns = node.getConnections(peerIdFromString(peerId));
      for (const c of conns) { try { await c.close(); } catch { /* ignore */ } }
    } catch { /* ignore */ }
    try { await node.dial(peerIdFromString(peerId)); }
    catch (err) { log.debug(`channel-health: re-dial to ${peerId.slice(0, 12)} failed: ${err.message}`); }
  }

  // gossipsub keeps one OutboundStream per peer; readableLength is the bytes
  // queued and not yet read by that peer.
  function _outboundBacklogBytes() {
    const streams = pubsub && pubsub.streamsOutbound;
    if (!streams || typeof streams.entries !== "function") return [];
    const out = [];
    for (const [peerId, os] of streams.entries()) {
      const n = os && os.pushable ? Number(os.pushable.readableLength) || 0 : 0;
      out.push([String(peerId), n]);
    }
    return out;
  }

  // ── Own binding ──────────────────────────────────────────────────────────
  function _publishBinding() {
    // Both modes announce: a derived-mode node's binding tells peers it is on
    // its derived key again after a move back.
    if (!nodeId || !nodePrivateKey) return;
    try {
      const b = _getOwnBinding();   // re-signed only every 10 minutes (churn limit)
      const buf = encode("P2pBinding", { nodeId: b.nodeId, peerId: b.peerId, issuedAt: b.issuedAt, signature: hexToBytes(b.signature) });
      pubsub.publish(TOPICS.P2P_BINDINGS, buf).then(() => { _netMetrics.p2p_bindings_published++; }).catch(() => { });
    } catch (err) { log.warn(`binding publish failed: ${err.message}`); }
  }
  function _scheduleBindingPublish() {
    if (_bindingTimer) return;
    // Debounced, and late enough for gossipsub to know the new peer's topics.
    _bindingTimer = setTimeout(() => { _bindingTimer = null; _publishBinding(); }, 3000);
    if (_bindingTimer.unref) _bindingTimer.unref();
  }
  _bindingInterval = setInterval(_publishBinding, 10 * 60 * 1000);
  if (_bindingInterval.unref) _bindingInterval.unref();

  // ── Binding sync: push everything we know to a newly trusted peer ─────────
  async function _pushBindings(pid) {
    const conn = connectionTrust.boundConnection(pid);
    if (!conn || conn.status !== "open") return;
    const list = bindings.all();
    if (!list.length) return;
    try {
      const body = encode("P2pBindingList", { bindings: list.map((b) => ({ nodeId: b.nodeId, peerId: b.peerId, issuedAt: b.issuedAt, signature: hexToBytes(b.signature) })) });
      const head = Buffer.alloc(4); head.writeUInt32BE(body.length, 0);
      const stream = await conn.newStream(BINDINGS_SYNC_PROTOCOL);
      await stream.sink([Buffer.concat([head, Buffer.from(body)])]);
    } catch { /* older release, or the connection went away */ }
  }
  await node.handle(BINDINGS_SYNC_PROTOCOL, async ({ stream, connection }) => {
    const pid = connection.remotePeer.toString();
    if (!connectionTrust.isBound(pid, connection.id)) { try { stream.abort(new Error("not trusted")); } catch { /* ignore */ } return; }
    try {
      const chunks = []; let got = 0; let need = -1;
      for await (const c of stream.source) {
        const buf = Buffer.from(c.subarray());
        chunks.push(buf); got += buf.length;
        if (need < 0 && got >= 4) { need = Buffer.concat(chunks).readUInt32BE(0); if (need > BINDINGS_SYNC_MAX_BYTES) throw new Error("too large"); }
        if (need >= 0 && got >= need + 4) break;
        if (got > BINDINGS_SYNC_MAX_BYTES + 4) throw new Error("too large");
      }
      if (need < 0 || got < need + 4) throw new Error("short");
      const m = decode("P2pBindingList", Buffer.concat(chunks).subarray(4, 4 + need));
      let updated = 0;
      for (const x of (m.bindings || []).slice(0, 4096)) {
        const r = bindings.add({ nodeId: x.nodeId, peerId: x.peerId, issuedAt: Number(x.issuedAt), signature: bytesToHex(x.signature) });
        if (r.updated) updated++; else if (!r.ok && !r.unknown) _netMetrics.p2p_bindings_rejected++;
      }
      if (updated) registeredAuthors.refresh().catch(() => { });
      try { await stream.close(); } catch { /* ignore */ }
    } catch { try { stream.abort(new Error("bad binding list")); } catch { /* ignore */ } }
  }, { maxInboundStreams: 1 });

  // A connection of an authorized peer that is not its bound one slipped past
  // the gater (for example it finished upgrading after the bind): close it.
  node.addEventListener("connection:open", (event) => {
    const conn = event.detail;
    if (connectionTrust.isStrayConnection(conn)) {
      _netMetrics.stray_connections_closed++;
      conn.close().catch(() => { try { conn.abort(new Error("stray")); } catch { /* ignore */ } });
    }
  });

  // gossipsub never recreates an outbound stream while the peer stays
  // connected. If an authorized peer's stream is gone or closed, put a new one
  // on its bound connection.
  function ensureGossipStreams() {
    for (const pid of _authorizedPeers.keys()) {
      try {
        const s = pubsub.streamsOutbound && pubsub.streamsOutbound.get(pid);
        const raw = s && s.rawStream;
        const healthy = raw && raw.status === "open" && raw.writeStatus !== "closed" && raw.writeStatus !== "closing";
        if (healthy) continue;
        const conn = connectionTrust.boundConnection(pid);
        if (!conn || conn.status !== "open") continue;
        if (s) { pubsub.streamsOutbound.delete(pid); s.close().catch(() => { }); }
        _netMetrics.gossip_streams_healed++;
        pubsub.createOutboundStream(conn.remotePeer, conn).catch(() => { });
      } catch { /* next peer */ }
    }
  }

  // Own short timer, so the heal does not depend on the scheduler being wired.
  const _healTimer = setInterval(ensureGossipStreams, 3000);
  if (_healTimer.unref) _healTimer.unref();

  function checkOutboundBacklog() {
    ensureGossipStreams();
    for (const [peerId, bytes] of _outboundBacklogBytes()) {
      if (!_outboundBacklog.observe(peerId, bytes)) continue;
      _netMetrics.backlog_disconnects++;
      log.warn(`gossip backlog: ${peerId.slice(0, 12)} has ${Math.round(bytes / 1048576)} MB queued and unread, rebuilding transport`);
      _forceRedial(peerId);
    }
  }

  // One-shot broadcast to every authorized peer over a direct stream.
  // Each peer gets its own dial → write(buf) → close. Failures on one
  // peer don't block the others; per-peer timeout protects against a
  // slow peer stalling the whole broadcast. Used for rotation-coord
  // traffic so delivery doesn't depend on gossipsub topic mesh state.
  async function broadcastToAuthorized(buf, protocol, { timeoutMs = 2000 } = {}) {
    const peerIds = [..._authorizedPeers.keys()];
    await Promise.all(peerIds.map(async (peerId) => {
      let stream = null;
      let timer = null;
      try {
        timer = setTimeout(() => {
          try { if (stream) stream.close(); } catch { /* ignore */ }
        }, timeoutMs);
        stream = await node.dialProtocol(peerIdFromString(peerId), protocol);
        await stream.sink([buf]);
        _channelHealth.recordSend(peerId, true);
      } catch (err) {
        log.debug(`broadcastToAuthorized to ${peerId.slice(0, 12)} on ${protocol} failed: ${err.message}`);
        if (_channelHealth.recordSend(peerId, false)) _forceRedial(peerId);
      } finally {
        if (timer) clearTimeout(timer);
        try { if (stream) stream.close(); } catch { /* ignore */ }
      }
    }));
  }

  // Send a single BatchAck directly to the batch author via a one-shot libp2p
  // stream. Returns true on successful delivery, false on any failure (caller
  // falls back to gossipsub). Only dials peers already in _authorizedPeers —
  // same auth model as broadcastToAuthorized. 3s timeout covers hung TCP
  // connections while keeping the fast path (authorized peer online) sub-ms.
  async function sendAckDirect(ackBuf, authorNodeId) {
    let targetPeerId = null;
    for (const [peerId, tipNodeId] of _authorizedPeers) {
      if (tipNodeId === authorNodeId) { targetPeerId = peerId; break; }
    }
    if (!targetPeerId) return false;
    let stream = null;
    let timer = null;
    try {
      timer = setTimeout(() => {
        try { if (stream) stream.close(); } catch { /* ignore */ }
      }, CONSENSUS.ACK_STREAM_TIMEOUT_MS);
      stream = await node.dialProtocol(peerIdFromString(targetPeerId), CONSENSUS_ACK_PROTOCOL);
      await stream.sink([ackBuf]);
      _channelHealth.recordSend(targetPeerId, true);
      return true;
    } catch (err) {
      log.debug(`sendAckDirect to ${authorNodeId.slice(-8)} failed: ${err.message}`);
      if (_channelHealth.recordSend(targetPeerId, false)) _forceRedial(targetPeerId);
      return false;
    } finally {
      if (timer) clearTimeout(timer);
      try { if (stream) stream.close(); } catch { /* ignore */ }
    }
  }

  // Request a specific ack from a peer (#48). A opens a stream to B, writes
  // the batchHashHex (UTF-8), B responds with the encoded BatchAck bytes if
  // cached or an empty buffer if not. Returns the ack Buffer or null.
  async function sendAckRequest(batchHashHex, ackerNodeId) {
    let targetPeerId = null;
    for (const [peerId, tipNodeId] of _authorizedPeers) {
      if (tipNodeId === ackerNodeId) { targetPeerId = peerId; break; }
    }
    if (!targetPeerId) return null;
    let stream = null;
    let timer = null;
    try {
      timer = setTimeout(() => {
        try { if (stream) stream.close(); } catch { /* ignore */ }
      }, CONSENSUS.ACK_STREAM_TIMEOUT_MS);
      stream = await node.dialProtocol(peerIdFromString(targetPeerId), CONSENSUS_ACK_REQUEST_PROTOCOL);
      await stream.sink([Buffer.from(batchHashHex, "utf8")]);
      const chunks = [];
      for await (const chunk of stream.source) {
        chunks.push(chunk.subarray ? chunk.subarray() : chunk);
      }
      const response = Buffer.concat(chunks);
      return response.length > 0 ? response : null;
    } catch (err) {
      log.debug(`sendAckRequest to ${ackerNodeId.slice(-8)} failed: ${err.message}`);
      return null;
    } finally {
      if (timer) clearTimeout(timer);
      try { if (stream) stream.close(); } catch { /* ignore */ }
    }
  }

  // Re-handshake connected-but-unauthorized peers. The one-shot peer:connect path
  // can permanently miss the window (a joiner rejects us while mid-catch-up stale,
  // then no new peer:connect fires). initiate() runs over the existing connection
  // via dialProtocol and no-ops on already-authorized peers.
  function reHandshakeUnauthorized() {
    let conns = [];
    try { conns = node.getConnections(); } catch { return; }
    for (const pid of unauthorizedPeers(conns, _authorizedPeers)) {
      _netMetrics.rehandshakes++;
      initiate(pid, ctx).catch(() => { });
    }
  }

  // ── Public interface ───────────────────────────────────────────────────
  /** Drop every connection to a peer. Idempotent: no connection, no-op. */
  function hangUp(peerId) {
    return node.hangUp(peerIdFromString(peerId)).catch(() => { });
  }

  return {
    /** The underlying libp2p node */
    node,

    /** This node's peer ID string */
    peerId: node.peerId.toString(),
    TOPICS,

    /** Register callback for when a peer completes TIP handshake */
    onPeerAuthorized(fn) { _onPeerAuthorized = fn; },
    /** Register callback for when the last connection to a peer closes */
    onPeerDisconnected(fn) { _onPeerDisconnected = fn; },
    setTransferGuard(fn) { _transferGuard = fn; },
    setStaleGossipCheck(fn) { _staleGossipCheck = fn; },

    /** Set GossipSub topic handlers (called after consensus init) */
    setTopicHandlers(h) { _topicHandlers = h; },

    /** All listen multiaddrs */
    multiaddrs: () => node.getMultiaddrs().map(ma => ma.toString()),

    /** Connected peer count (authorized only) */
    peerCount: () => _authorizedPeers.size,

    /** Re-arm bootstrap retry chains that have gone idle. Returns how many were armed. */
    rearmBootstrap: () => {
      const armed = Number(bootstrapReconnect.ensureRunning()) || 0;
      _bootstrapRearms += armed;
      return armed;
    },

    /** Configured bootstrap peers not connected right now. */
    missingBootstrapPeers: () => Number(bootstrapReconnect.missingCount ? bootstrapReconnect.missingCount() : 0) || 0,

    /** Total bootstrap chains re-armed by the isolation backstop since start. */
    bootstrapRearms: () => _bootstrapRearms,

    hangUp,

    /** Connected authorized peer IDs (libp2p peerId) */
    peers: () => [..._authorizedPeers.keys()],

    /** Map of authorized libp2p peerId → TIP node_id */
    authorizedPeers: () => Object.fromEntries(_authorizedPeers),

    /** Snapshot of gossipsub DirectPeers set (for tests + ops diagnostics) */
    directPeers: () => directPeers.list(),

    /** Cumulative connection-churn counters (connects/disconnects/closes/re-auth/force-redials). */
    metrics: () => ({
      ..._netMetrics,
      disconnects_by_peer: Object.fromEntries(_disconnectsByPeer),
      p2p_bindings_known: bindings.size(),
      gossip_relayed_by_author: Object.fromEntries([..._relayedByAuthor].map(([pid, n]) => [_authorizedPeers.get(pid) || pid, n])),
      outbound_backlog_by_peer: Object.fromEntries(_outboundBacklogBytes().map(([pid, b]) => [_authorizedPeers.get(pid) || pid, b])),
    }),

    /** Sample every peer's queued gossip bytes; redial a peer stuck over the cap. */
    checkOutboundBacklog,
    ensureGossipStreams,
    /** Current node-id -> peer-id bindings known to this node. */
    bindings: () => bindings.all(),
    p2pKeyMode: () => _keyMode,

    /** Per-peer outbound delivery health (send ok/fail, consecutive fails, last-ok age). */
    channelHealth: () => _channelHealth.snapshot().map((c) => ({
      ...c, tipNodeId: _authorizedPeers.get(c.peerId) || null,
    })),

    /** GossipSub mesh peers per subscribed topic; N+B liveness rides on the mesh. */
    meshPeers: () => {
      const out = {};
      for (const t of Object.values(TOPICS)) {
        try { out[t] = (pubsub.getMeshPeers?.(t) || []).length; }
        catch { out[t] = 0; }
      }
      return out;
    },

    /**
     * Build the `known_peers` list for sharing with another peer (#48).
     * Used by anti-entropy to attach a fresh roster to its sync-status
     * responses. Pass the recipient's libp2p peerId to exclude them from
     * their own list.
     * @param {string} excludePeerId  libp2p peerId to omit (typically the recipient)
     * @returns {Array<{node_id, multiaddrs[]}>}
     */
    knownPeers: async (excludePeerId) => buildKnownPeers(node, _authorizedPeers, excludePeerId, peerIdFromString),

    /**
     * Publish a message to a GossipSub topic.
     * @param {string} topic   One of TOPICS.*
     * @param {Buffer|Uint8Array} data  Protobuf-encoded message
     */
    async publish(topic, data) {
      try { await pubsub.publish(topic, data); }
      catch (err) { log.warn(`Publish to ${topic} failed: ${err.message}`); }
    },

    /**
     * Register a custom stream protocol handler.
     * @param {string} protocol  e.g. "/tip/sync/1.0.0"
     * @param {Function} handler  ({ stream, connection }) => void
     */
    async handle(protocol, handler) {
      await node.handle(protocol, handler);
      log.info(`Registered protocol handler: ${protocol}`);
    },

    /**
     * Open a stream to a peer for a custom protocol.
     * @param {string} peerId   Remote peer ID
     * @param {string} protocol e.g. "/tip/sync/1.0.0"
     * @returns {Promise<Stream>}
     */
    async openStream(peerId, protocol, opts) {
      return node.dialProtocol(peerIdFromString(peerId), protocol, opts);
    },

    broadcastToAuthorized,
    sendAckDirect,
    sendAckRequest,
    reHandshakeUnauthorized,
    authorizedPeerCount: () => _authorizedPeers.size,
    ROTATION_COORD_PROTOCOL,
    ROTATION_REPAIR_PROTOCOL,
    CONSENSUS_ACK_PROTOCOL,
    CONSENSUS_ACK_REQUEST_PROTOCOL,
    HEARTBEAT_PROTOCOL,

    async stop() {
      _stopped = true;
      for (const pid of [..._fallbackTimers.keys()]) _clearFallback(pid);
      rateLimiter.stop();
      bootstrapReconnect.stop();
      registeredAuthors.stop();
      if (_bindingTimer) clearTimeout(_bindingTimer);
      if (_bindingInterval) clearInterval(_bindingInterval);
      clearInterval(_healTimer);
      if (streamGate) streamGate.stop();
      bindings.flush();
      if (_v2SaveTimer) { clearTimeout(_v2SaveTimer); _v2SaveTimer = null; _saveV2Seen(); }
      _authorizedPeers.clear();
      pubsub.unsubscribe(TOPICS.CERTIFICATES);
      pubsub.unsubscribe(TOPICS.MEMPOOL);
      pubsub.unsubscribe(TOPICS.CONSENSUS);
      pubsub.unsubscribe(TOPICS.P2P_BINDINGS);
      await node.stop();
      log.info("libp2p node stopped");
    },
  };
}

module.exports = { createNetworkNode, TOPICS, CONSENSUS_ACK_PROTOCOL, HEARTBEAT_PROTOCOL, UNAUTHORIZED_APP_SCORE };