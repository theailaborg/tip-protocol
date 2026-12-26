/**
 * @file @tip-protocol/node/src/network/handshake.js
 * @description TIP Handshake Protocol — mutual node authentication.
 *
 * After libp2p connects two peers, they exchange TIP handshake messages
 * to prove they are registered nodes by signing with their ML-DSA-65 key.
 * Unauthorized peers are disconnected.
 *
 * v2 (/tip/handshake/2.0.0, see handshake-v2.js) is tried first; the v1 flow
 * below remains only for peers on an older release, with the extra rules in
 * handleIncoming.
 *
 * Flow:
 *   1. Lower peerId initiates (deterministic — prevents duplicate handshakes)
 *   2. Initiator sends: Handshake { nodeId, round, chainId, signature }
 *   3. Responder verifies signature against node registry
 *   4. Responder sends: HandshakeAck { nodeId, round, signature }
 *   5. Initiator verifies ack
 *   6. Both mark each other as authorized
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const { CONSENSUS } = require("../../../shared/protocol-constants");
const { PROTOCOL } = require("../../../shared/constants");
const { mldsaSign, mldsaVerify } = require("../../../shared/crypto");
const { encode, decode, bytesToHex, hexToBytes } = require("./proto");
const { buildKnownPeers, dialKnownPeers } = require("./peer-discovery");
const { HANDSHAKE_V2_PROTOCOL, respondV2, initiateV2, refuseBusy, settled, peerMatchesNode } = require("./handshake-v2");
const { getLogger } = require("../logger");

const log = getLogger("tip.handshake");

/**
 * Create handshake payload and signature.
 * Signs: "${nodeId}:${round}:${chainId}:${genesisHash}" with ML-DSA-65.
 * The genesis hash is the cryptographic anchor — chain_id is only a
 * human-readable label and can collide across forks, so we include the
 * hash (SHAKE-256 over canonical genesis payload) in both the payload
 * and the signature. Peers with mismatched genesis are rejected even if
 * their chain_id label happens to match.
 */
function createPayload(nodeId, nodePrivateKey, chainId, genesisHash, getLatestRound) {
  const round = getLatestRound();
  const payload = `${nodeId}:${round}:${chainId}:${genesisHash}`;
  const signature = nodePrivateKey ? mldsaSign(payload, nodePrivateKey) : "";
  return { nodeId, round, chainId, genesisHash, signature };
}

/**
 * Verify a peer's handshake signature against the node registry.
 * Rejects peers whose genesis_hash doesn't match ours: prevents joining a forked
 * network, and (since genesis_hash commits to the founding params) a node on a
 * divergent founding config.
 * @returns {{ valid: boolean, nodeId?: string, error?: string }}
 */
function verify(peerNodeId, peerChainId, peerRound, peerSignature, peerGenesisHash, chainId, genesisHash, getNodeKey) {
  if (peerChainId !== chainId) {
    return { valid: false, error: `Chain ID mismatch: ${peerChainId} !== ${chainId}` };
  }

  if (!peerGenesisHash || peerGenesisHash !== genesisHash) {
    return { valid: false, error: `Genesis hash mismatch: peer=${(peerGenesisHash || "").slice(0, 16)} ours=${genesisHash.slice(0, 16)}` };
  }

  const pubKey = getNodeKey(peerNodeId);
  if (!pubKey) {
    return { valid: false, error: `Node ${peerNodeId} not in registry` };
  }

  const payload = `${peerNodeId}:${peerRound}:${peerChainId}:${peerGenesisHash}`;
  if (!mldsaVerify(payload, peerSignature, pubKey)) {
    return { valid: false, error: `Invalid signature from ${peerNodeId}` };
  }

  return { valid: true, nodeId: peerNodeId };
}

/**
 * Handle incoming handshake stream (we are the responder).
 * Reads the peer's handshake, verifies it, sends our ack.
 *
 * @param {{ stream, connection }} args  libp2p protocol handler args
 * @param {Object} ctx  Shared context from createNetworkNode
 */
async function handleIncoming({ stream, connection }, ctx) {
  const remotePeerId = connection.remotePeer.toString();
  try {
    // Read peer's handshake message
    let handshakeData = null;
    for await (const chunk of stream.source) {
      handshakeData = chunk.subarray();
      break;
    }

    if (!handshakeData) {
      log.warn(`Empty message from ${remotePeerId.slice(0, 12)}`);
      await stream.close();
      return;
    }

    const msg = decode("Handshake", handshakeData);
    const peerNodeId = msg.nodeId || "";
    const peerChainId = msg.chainId || "";
    const peerRound = Number(msg.latestRound || 0);
    const peerSignature = bytesToHex(msg.signature) || "";
    const peerGenesisHash = bytesToHex(msg.genesisHash) || "";

    // Verify against node registry + genesis anchor
    let result = verify(peerNodeId, peerChainId, peerRound, peerSignature, peerGenesisHash, ctx.chainId, ctx.genesisHash, ctx.getNodeKey);
    // v1 carries no challenge, so it is accepted only from the peer id that
    // belongs to the claimed node, only while v1 is still allowed, and never
    // from a node that has already proven itself to us with v2.
    if (result.valid) {
      if (ctx.requireV2) { result = { valid: false, error: "Handshake v2 required" }; _noteVersion(ctx, "v1_refused"); }
      else if (ctx.v2SeenNodes && ctx.v2SeenNodes.has(peerNodeId)) { result = { valid: false, error: "Handshake v2 required for this node" }; _noteVersion(ctx, "v1_refused"); }
      else if (typeof ctx.isMigratedNode === "function" && await ctx.isMigratedNode(peerNodeId)) { result = { valid: false, error: "Handshake v2 required for this node" }; _noteVersion(ctx, "v1_refused"); }
      else if (!(await peerMatchesNode(remotePeerId, peerNodeId))) result = { valid: false, error: "Peer id does not belong to that node" };
    }

    if (!result.valid) {
      log.warn(`Rejected from ${remotePeerId.slice(0, 12)}: ${result.error}`);
      // Tell the peer why we're closing — otherwise they only see their
      // own "No ack from X" timeout and have no idea whether it's a config
      // problem on their side, a registry miss, or a genesis mismatch.
      try {
        const rejectMsg = encode("HandshakeAck", {
          nodeId: ctx.nodeId || "",
          latestRound: 0,
          merkleRoot: Buffer.alloc(0),
          syncNeeded: false,
          signature: Buffer.alloc(0),
          genesisHash: Buffer.alloc(0),
          error: result.error,
        });
        await stream.sink([rejectMsg]);
      } catch { /* best-effort — if we can't send the reject, we still close */ }
      await stream.close();
      _closeConn(ctx, remotePeerId, connection);
      return;
    }

    // Send our ack. Include a `known_peers` hint (#38) so the joiner can
    // dial the rest of the federation without env-var coordination. The
    // list reflects our current authorized set + live connection addresses
    // at this moment; stale entries are omitted (peers we've lost
    // connection to don't make useful bootstrap hints).
    const hs = createPayload(ctx.nodeId, ctx.nodePrivateKey, ctx.chainId, ctx.genesisHash, ctx.getLatestRound);
    const knownPeers = await buildKnownPeers(ctx.node, ctx.authorizedPeers, remotePeerId, ctx.peerIdFromString);
    const ack = encode("HandshakeAck", {
      nodeId: hs.nodeId,
      latestRound: hs.round,
      merkleRoot: hexToBytes(ctx.getMerkleRoot() || ""),
      syncNeeded: Math.abs(peerRound - hs.round) > 2,
      signature: hexToBytes(hs.signature),
      genesisHash: hexToBytes(hs.genesisHash),
      knownPeers: knownPeers.map(kp => ({ nodeId: kp.node_id, multiaddrs: kp.multiaddrs })),
    });

    await stream.sink([ack]);

    // Authorized
    _noteVersion(ctx, "v1");
    _authorize(ctx, remotePeerId, peerNodeId, connection);

  } catch (err) {
    log.warn(`Error from ${remotePeerId.slice(0, 12)}: ${err.message}`);
    try { await stream.close(); } catch { /* ignore */ }
  }
}

/**
 * Initiate handshake to a newly connected peer (we are the initiator).
 * Retries dial up to CONSENSUS.HANDSHAKE_MAX_RETRIES times.
 *
 * @param {string} remotePeerId  libp2p peer ID string
 * @param {Object} ctx  Shared context from createNetworkNode
 */
/**
 * Mark a peer authorized. Side effects (direct peers, peer announce, peer
 * sync) run only when the peer goes from unauthorized to authorized, so two
 * handshakes that both succeed do not repeat them.
 */
function _noteVersion(ctx, what) { if (typeof ctx.onHandshake === "function") { try { ctx.onHandshake(what); } catch { /* metrics only */ } } }

/**
 * Close one connection after a failed handshake, never every connection to
 * that peer id (a junk frame on one connection must not cut a good link), and
 * never the connection another attempt has just authorized.
 */
function _closeConn(ctx, remotePeerId, conn) {
  if (!conn) return;
  if (typeof ctx.isBoundConnection === "function" && ctx.isBoundConnection(remotePeerId, conn.id)) return;
  conn.close().catch(() => { try { conn.abort(new Error("handshake failed")); } catch { /* ignore */ } });
}

/** Open a handshake stream on a known connection: { conn, stream }. */
async function _openStream(ctx, remotePeerId, protocol) {
  const peer = ctx.peerIdFromString(remotePeerId);
  if (typeof ctx.node.dial !== "function") {
    return { conn: null, stream: await ctx.node.dialProtocol(peer, protocol) };
  }
  const conn = await ctx.node.dial(peer);
  try {
    return { conn, stream: await conn.newStream(protocol) };
  } catch (err) {
    err.conn = conn;
    throw err;
  }
}

function _authorize(ctx, remotePeerId, peerNodeId, conn) {
  // The connection may have closed while the handshake finished. Trusting it
  // would leave a peer that is authorized, unreachable and never dialed again.
  if (conn && conn.status && conn.status !== "open") {
    log.info(`Handshake with ${remotePeerId.slice(0, 12)} finished on a closed connection; waiting for the next one`);
    return;
  }
  // Trust is bound to the connection the handshake ran on; any other
  // connection to this peer id is closed (it never proved anything).
  if (conn && typeof ctx.bindConnection === "function") ctx.bindConnection(remotePeerId, conn);
  const previous = ctx.authorizedPeers.get(remotePeerId);
  ctx.authorizedPeers.set(remotePeerId, peerNodeId);
  if (previous === peerNodeId) return;
  log.notice(`OK: ${peerNodeId} (peer ${remotePeerId.slice(0, 12)}) — authorized`);
  if (ctx.onPeerAuthorized) ctx.onPeerAuthorized(remotePeerId, peerNodeId);
}

// One outbound handshake in flight per peer; repeat calls join it.
const _inFlight = new WeakMap();   // ctx -> Map<peerId, Promise>

async function initiate(remotePeerId, ctx) {
  if (ctx.authorizedPeers.has(remotePeerId)) return;
  let running = _inFlight.get(ctx);
  if (!running) { running = new Map(); _inFlight.set(ctx, running); }
  const existing = running.get(remotePeerId);
  if (existing) return existing;
  const p = _initiate(remotePeerId, ctx).finally(() => { running.delete(remotePeerId); });
  running.set(remotePeerId, p);
  return p;
}

async function _initiate(remotePeerId, ctx) {
  if (ctx.authorizedPeers.has(remotePeerId)) return;
  if (!ctx.nodeId || !ctx.nodePrivateKey) {
    log.warn("Cannot initiate — node not registered (no nodeId/privateKey)");
    return;
  }

  // Handshake v2 first. Fall back to v1 only when the peer does not offer v2
  // (an older release), v1 is still allowed, this peer has not done v2, and
  // its peer id is a registered node's derived one (v1 sends our signature
  // first, so it is never offered to an unknown peer).
  const v2 = await _tryV2(remotePeerId, ctx);
  if (v2.status !== "unsupported") return;
  const refuseV1 = ctx.requireV2 || (ctx.v2SeenPeers && ctx.v2SeenPeers.has(remotePeerId))
    || (typeof ctx.shouldRefuseV1ForPeer === "function" && await ctx.shouldRefuseV1ForPeer(remotePeerId));
  if (refuseV1) {
    log.warn(`Peer ${remotePeerId.slice(0, 12)} does not offer handshake v2; refusing v1`);
    _noteVersion(ctx, "v1_refused");
    _closeConn(ctx, remotePeerId, v2.conn);
    return;
  }

  // Dial with retries (v1)
  const maxRetries = CONSENSUS.HANDSHAKE_MAX_RETRIES;
  let stream;
  let conn = null;
  for (let attempt = 1; attempt <= maxRetries; attempt++) {
    try {
      ({ conn, stream } = await _openStream(ctx, remotePeerId, ctx.handshakeProtocol));
      break;
    } catch (err) {
      if (attempt === maxRetries) {
        log.warn(`Dial to ${remotePeerId.slice(0, 12)} failed after ${maxRetries} attempts: ${err.message}`);
        _closeConn(ctx, remotePeerId, err.conn);
        return;
      }
      log.debug(`Dial attempt ${attempt}/${maxRetries} to ${remotePeerId.slice(0, 12)} failed, retrying...`);
      await new Promise(r => setTimeout(r, attempt * 500));
    }
  }

  try {
    // Send our handshake
    const hs = createPayload(ctx.nodeId, ctx.nodePrivateKey, ctx.chainId, ctx.genesisHash, ctx.getLatestRound);
    const msg = encode("Handshake", {
      nodeId: hs.nodeId,
      publicKey: Buffer.alloc(0), // not needed — registry has the key
      latestRound: hs.round,
      merkleRoot: hexToBytes(ctx.getMerkleRoot() || ""),
      protocolVersion: PROTOCOL.version,
      chainId: hs.chainId,
      signature: hexToBytes(hs.signature),
      genesisHash: hexToBytes(hs.genesisHash),
    });

    await settled(stream.sink([msg]));

    // Read ack with timeout
    const timeout = setTimeout(() => {
      try { stream.close(); } catch { /* ignore */ }
    }, ctx.handshakeTimeoutMs);

    let ackData = null;
    for await (const chunk of stream.source) {
      ackData = chunk.subarray();
      break;
    }
    clearTimeout(timeout);

    if (!ackData) {
      log.warn(`No ack from ${remotePeerId.slice(0, 12)}`);
      await settled(stream.close());
      _closeConn(ctx, remotePeerId, conn);
      return;
    }

    // Verify ack. Ack doesn't carry chain_id on the wire (always ours), but
    // it does carry genesis_hash so we can reject a peer with a colliding
    // chain_id label but different genesis.
    const ack = decode("HandshakeAck", ackData);

    // Explicit rejection from peer — they told us why they're closing.
    // Much more useful than the previous "No ack from X" silent timeout.
    if (ack.error) {
      log.warn(`Rejected by ${remotePeerId.slice(0, 12)}: ${ack.error}`);
      await settled(stream.close());
      _closeConn(ctx, remotePeerId, conn);
      return;
    }

    const peerNodeId = ack.nodeId || "";
    const peerRound = Number(ack.latestRound || 0);
    const peerSignature = bytesToHex(ack.signature) || "";
    const peerGenesisHash = bytesToHex(ack.genesisHash) || "";

    let result = verify(peerNodeId, ctx.chainId, peerRound, peerSignature, peerGenesisHash, ctx.chainId, ctx.genesisHash, ctx.getNodeKey);
    if (result.valid && !(await peerMatchesNode(remotePeerId, peerNodeId))) result = { valid: false, error: "Peer id does not belong to that node" };
    await settled(stream.close());

    if (!result.valid) {
      log.warn(`Ack rejected from ${remotePeerId.slice(0, 12)}: ${result.error}`);
      _closeConn(ctx, remotePeerId, conn);
      return;
    }

    // Authorized
    _noteVersion(ctx, "v1");
    _authorize(ctx, remotePeerId, peerNodeId, conn);

    // #38: auto-dial peers the responder hinted at. Fire-and-forget —
    // each dial triggers its own peer:connect event which runs `initiate`
    // against the new peer, so trust isn't transitive — every discovered
    // peer still proves identity via TIP handshake. Empty or missing
    // list is a no-op (peer hasn't upgraded, or we're the only
    // authorized peer they know).
    const knownPeers = (ack.knownPeers || []).map(kp => ({
      node_id: kp.nodeId || "",
      multiaddrs: Array.isArray(kp.multiaddrs) ? kp.multiaddrs : [],
    }));
    if (knownPeers.length > 0) {
      dialKnownPeers(ctx.node, knownPeers, ctx.authorizedPeers, ctx.nodeId, log);
    }

  } catch (err) {
    log.warn(`Initiate to ${remotePeerId.slice(0, 12)} failed: ${err.message}`);
    try { await settled(stream.close()); } catch { /* ignore */ }
  }
}

function _isUnsupportedProtocol(err) {
  const s = `${err && err.name} ${err && err.code} ${err && err.message}`;
  return /UnsupportedProtocol|protocol selection failed|ERR_UNSUPPORTED_PROTOCOL|not supported/i.test(s);
}

/**
 * Run the v2 initiator. Returns { status, conn } where status is "ok",
 * "failed" (handled, that connection closed) or "unsupported" (the peer does
 * not speak v2; the caller may fall back to v1 on the same connection).
 */
async function _tryV2(remotePeerId, ctx) {
  const maxRetries = CONSENSUS.HANDSHAKE_MAX_RETRIES;
  let stream = null;
  let conn = null;
  for (let attempt = 1; attempt <= maxRetries; attempt++) {
    try {
      ({ conn, stream } = await _openStream(ctx, remotePeerId, HANDSHAKE_V2_PROTOCOL));
      break;
    } catch (err) {
      if (_isUnsupportedProtocol(err)) return { status: "unsupported", conn: err.conn || null };
      if (attempt === maxRetries) {
        log.warn(`Dial to ${remotePeerId.slice(0, 12)} failed after ${maxRetries} attempts: ${err.message}`);
        _closeConn(ctx, remotePeerId, err.conn);
        return { status: "failed", conn: err.conn || null };
      }
      await new Promise((r) => setTimeout(r, attempt * 500));
    }
  }
  const r = await initiateV2(stream, remotePeerId, ctx);
  try { await settled(stream.close()); } catch { /* ignore */ }
  if (!r.ok && r.busy) {
    // The peer is at capacity: keep the connection and try again shortly.
    log.info(`Handshake v2 with ${remotePeerId.slice(0, 12)}: peer busy, retrying`);
    const t = setTimeout(() => { if (!ctx.authorizedPeers.has(remotePeerId)) initiate(remotePeerId, ctx).catch(() => { }); }, 1000 + Math.floor(Math.random() * 2000));
    if (t.unref) t.unref();
    return { status: "busy", conn };
  }
  if (!r.ok) {
    log.warn(`Handshake v2 with ${remotePeerId.slice(0, 12)} failed: ${r.error}`);
    _closeConn(ctx, remotePeerId, conn);
    return { status: "failed", conn };
  }
  if (ctx.v2SeenNodes) ctx.v2SeenNodes.add(r.nodeId);
  if (ctx.v2SeenPeers) ctx.v2SeenPeers.add(remotePeerId);
  if (typeof ctx.onV2Seen === "function") ctx.onV2Seen(r.nodeId);
  if (typeof ctx.onPeerProven === "function") ctx.onPeerProven(r.nodeId, remotePeerId);
  _noteVersion(ctx, "v2");
  _authorize(ctx, remotePeerId, r.nodeId, conn);
  if (r.knownPeers && r.knownPeers.length > 0) dialKnownPeers(ctx.node, r.knownPeers, ctx.authorizedPeers, ctx.nodeId, log);
  return { status: "ok", conn };
}

/**
 * Responder for /tip/handshake/2.0.0. The responder signs before the
 * initiator has proven anything, so concurrent responses are capped.
 */
const V2_PER_IP = 2;
const V2_KNOWN_CAP = 64;

/**
 * Take a v2 response slot, after the Hello has arrived and before we sign.
 * The responder signs before the initiator has proven anything, so slots are
 * capped, in two lanes:
 *   known: the peer id is a registered node's (already known to us, its
 *          derived id, or named by a valid binding in the Hello). One at a
 *          time per peer id, so this lane is bounded by the registry.
 *   open:  anything else. A few per address and a global cap.
 * Returns a release function, or null when busy (the initiator is told
 * "busy" and retries).
 */
async function _admitV2(ctx, { remotePeerId, nodeId, binding, connection }) {
  if (!ctx.v2ActiveByPeer) ctx.v2ActiveByPeer = new Map();
  if (!ctx.v2ActiveByIp) ctx.v2ActiveByIp = new Map();
  let known = false;
  try {
    known = (typeof ctx.isKnownNodePeer === "function" && ctx.isKnownNodePeer(remotePeerId))
      || await peerMatchesNode(remotePeerId, nodeId)
      || (!!binding && typeof ctx.acceptHelloBinding === "function" && await ctx.acceptHelloBinding(binding, nodeId, remotePeerId));
  } catch { known = false; }
  const ip = _remoteHost(connection);
  const busy = ctx.v2ActiveByPeer.get(remotePeerId)
    || (known ? (ctx.v2ActiveKnown || 0) >= V2_KNOWN_CAP
      : ((ctx.v2ActiveByIp.get(ip) || 0) >= V2_PER_IP || (ctx.v2Active || 0) >= (ctx.maxConcurrentV2Responses || 8)));
  if (busy) {
    if (typeof ctx.onHandshake === "function") { try { ctx.onHandshake("busy"); } catch { /* metrics */ } }
    return null;
  }
  ctx.v2ActiveByPeer.set(remotePeerId, 1);
  if (known) ctx.v2ActiveKnown = (ctx.v2ActiveKnown || 0) + 1;
  else { ctx.v2Active = (ctx.v2Active || 0) + 1; ctx.v2ActiveByIp.set(ip, (ctx.v2ActiveByIp.get(ip) || 0) + 1); }
  let released = false;
  return () => {
    if (released) return;
    released = true;
    ctx.v2ActiveByPeer.delete(remotePeerId);
    if (known) ctx.v2ActiveKnown -= 1;
    else {
      ctx.v2Active -= 1;
      const n = (ctx.v2ActiveByIp.get(ip) || 1) - 1;
      if (n > 0) ctx.v2ActiveByIp.set(ip, n); else ctx.v2ActiveByIp.delete(ip);
    }
  };
}
function _remoteHost(connection) {
  try { return connection.remoteAddr.toOptions().host; } catch { return "?"; }
}

async function handleIncomingV2({ stream, connection }, ctx) {
  const remotePeerId = connection.remotePeer.toString();
  let r;
  try {
    r = await respondV2({ stream, connection }, {
      ...ctx,
      admitV2: (hello) => _admitV2(ctx, hello),
      buildKnownPeers: (exclude) => buildKnownPeers(ctx.node, ctx.authorizedPeers, exclude, ctx.peerIdFromString),
    });
  } catch (err) { r = { ok: false, error: err.message || String(err) }; }
  if (!r.ok && r.error === "busy") return;
  try { await settled(stream.close()); } catch { /* ignore */ }
  if (!r.ok) {
    log.warn(`Rejected v2 from ${remotePeerId.slice(0, 12)}: ${r.error}`);
    _closeConn(ctx, remotePeerId, connection);
    return;
  }
  if (ctx.v2SeenNodes) ctx.v2SeenNodes.add(r.nodeId);
  if (ctx.v2SeenPeers) ctx.v2SeenPeers.add(remotePeerId);
  if (typeof ctx.onV2Seen === "function") ctx.onV2Seen(r.nodeId);
  if (typeof ctx.onPeerProven === "function") ctx.onPeerProven(r.nodeId, remotePeerId);
  _noteVersion(ctx, "v2");
  _authorize(ctx, remotePeerId, r.nodeId, connection);
}

/**
 * Connected peers (libp2p peerId strings) we have not authorized yet — the set
 * reHandshakeUnauthorized retries. Dedups by peerId; skips authorized peers.
 */
function unauthorizedPeers(connections, authorizedPeers) {
  const seen = new Set();
  const out = [];
  for (const conn of connections || []) {
    const pid = conn && conn.remotePeer && conn.remotePeer.toString();
    if (!pid || seen.has(pid) || authorizedPeers.has(pid)) continue;
    seen.add(pid);
    out.push(pid);
  }
  return out;
}

module.exports = { createPayload, verify, handleIncoming, handleIncomingV2, initiate, unauthorizedPeers, HANDSHAKE_V2_PROTOCOL, _admitV2 };
