/**
 * @file src/network/gossip-stream-gate.js
 * @description Hands gossipsub's inbound streams to it only from a peer's
 * trusted connection.
 *
 * gossipsub keeps one inbound stream per peer id and treats every new one as
 * the canonical stream, closing the previous one. Before a peer is
 * authorized, any connection presenting its peer id could therefore displace
 * the real peer's stream. This gate sits in front of gossipsub's protocol
 * handler:
 *   - authorized peer, its bound connection: passed straight through;
 *   - authorized peer, any other connection: closed;
 *   - not yet authorized: parked, the newest stream per connection, until the
 *     peer is bound (the bound connection's stream is then delivered and the
 *     rest closed) or a timeout passes.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const DEFAULT_PARK_MS = 30_000;
const DEFAULT_MAX_PARKED = 256;
const DEFAULT_MAX_PER_PEER = 2;
const DEFAULT_MAX_PER_HOST = 8;

function _drop(stream) {
  try { stream.abort(new Error("gossip stream not on the trusted connection")); } catch { /* ignore */ }
}

/**
 * @param {object} o
 * @param {(args:{stream:any,connection:any}) => void} o.deliver  gossipsub's own handler
 * @param {(pid:string) => boolean} o.isAuthorized
 * @param {(pid:string, connId:string) => boolean} o.isBound
 * @param {number} [o.parkMs]
 * @param {number} [o.maxParked]
 * @param {object} [o.metrics]
 */
function _host(connection) {
  try { return connection.remoteAddr.toOptions().host; } catch { return "?"; }
}

function createGossipStreamGate({ deliver, isAuthorized, isBound, parkMs = DEFAULT_PARK_MS, maxParked = DEFAULT_MAX_PARKED, maxPerPeer = DEFAULT_MAX_PER_PEER, maxPerHost = DEFAULT_MAX_PER_HOST, metrics = {} }) {
  const parked = new Map();   // connection id -> { stream, connection, timer }
  const _bump = (k) => { metrics[k] = (metrics[k] || 0) + 1; };

  function _unpark(connId) {
    const p = parked.get(connId);
    if (!p) return null;
    parked.delete(connId);
    clearTimeout(p.timer);
    return p;
  }

  function onStream({ stream, connection }) {
    const pid = connection.remotePeer.toString();
    if (isAuthorized(pid)) {
      if (isBound(pid, connection.id)) return deliver({ stream, connection });
      _bump("gossip_streams_refused");
      return _drop(stream);
    }
    const prior = _unpark(connection.id);
    if (prior) _drop(prior.stream);                       // newest per connection, as gossipsub would
    // Per peer id, per address and in total, so unauthenticated connections
    // from one place cannot crowd out an honest peer's stream.
    let byPeer = 0; let byHost = 0; const host = _host(connection);
    for (const p of parked.values()) {
      if (p.connection.remotePeer.toString() === pid) byPeer++;
      if (p.host === host) byHost++;
    }
    if (byPeer >= maxPerPeer || byHost >= maxPerHost || parked.size >= maxParked) { _bump("gossip_streams_refused"); return _drop(stream); }
    const timer = setTimeout(() => { const p = _unpark(connection.id); if (p) _drop(p.stream); }, parkMs);
    if (timer.unref) timer.unref();
    parked.set(connection.id, { stream, connection, timer, host });
    _bump("gossip_streams_parked");
  }

  /** The peer was bound to `connId`: deliver that connection's stream, drop the rest. */
  function onBound(pid, connId) {
    for (const [id, p] of [...parked]) {
      if (p.connection.remotePeer.toString() !== pid) continue;
      _unpark(id);
      if (id === connId && p.connection.status === "open") deliver({ stream: p.stream, connection: p.connection });
      else _drop(p.stream);
    }
  }

  function onConnectionClose(connId) {
    const p = _unpark(connId);
    if (p) _drop(p.stream);
  }

  function stop() { for (const id of [...parked.keys()]) onConnectionClose(id); }

  return { onStream, onBound, onConnectionClose, stop, size: () => parked.size };
}

/**
 * Put the gate in front of gossipsub's registered protocol handlers.
 * Returns the gate, or null if gossipsub's internals are not as expected.
 */
async function installGossipStreamGate({ node, pubsub, isAuthorized, isBound, metrics, parkMs, maxParked }) {
  if (!pubsub || typeof pubsub.onIncomingStream !== "function" || !Array.isArray(pubsub.multicodecs)) return null;
  const original = pubsub.onIncomingStream.bind(pubsub);
  const gate = createGossipStreamGate({ deliver: original, isAuthorized, isBound, metrics, parkMs, maxParked });
  const opts = { maxInboundStreams: pubsub.maxInboundStreams, maxOutboundStreams: pubsub.maxOutboundStreams, runOnLimitedConnection: pubsub.runOnLimitedConnection, force: true };
  for (const codec of pubsub.multicodecs) await node.handle(codec, (args) => gate.onStream(args), opts);
  return gate;
}

module.exports = { createGossipStreamGate, installGossipStreamGate };
