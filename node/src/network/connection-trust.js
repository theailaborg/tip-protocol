/**
 * @file @tip-protocol/node/src/network/connection-trust.js
 * @description Trust belongs to the one connection that completed the TIP
 * handshake, not to a libp2p peer id.
 *
 * gossipsub and libp2p route by peer id, so a second connection carrying an
 * authorized peer id would inherit that trust. This module:
 *   - binds an authorized peer to the connection its handshake ran on,
 *   - refuses a second connection for an authorized peer id at the gater
 *     (before any stream opens) while the bound connection is open. It never
 *     closes the bound connection itself: a dead link is found by the
 *     heartbeat, and only then can a newcomer take its place,
 *   - flags a stray connection that slipped past the gater (for example one
 *     that finished its upgrade late), so the caller closes it,
 *   - reports when the bound connection closes, so the peer is de-authorized
 *     even if other connections to that peer id remain.
 *
 * With secret network keys (p2p-key-store.js) nobody else can present a
 * node's peer id at all; this module is the second line for nodes still on
 * derived keys.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

/**
 * @param {Object} o
 * @param {Function} o.getNode           () => libp2p node (set after creation)
 * @param {Map}      o.authorizedPeers   peerId -> nodeId
 * @param {Object}   [o.metrics]         counters (duplicate_connections_denied)
 * @param {Object}   [o.log]
 */
function createConnectionTrust({ getNode, authorizedPeers, metrics = {}, log = null }) {
  const _bound = new Map();   // peerId -> connection id

  function _boundConnection(peerIdStr) {
    const id = _bound.get(peerIdStr);
    if (!id) return null;
    const node = getNode();
    if (!node) return null;
    try {
      return node.getConnections().find((c) => c.id === id && c.remotePeer.toString() === peerIdStr) || null;
    } catch { return null; }
  }

  /** Gater hook: deny a new connection for a peer id bound to an open connection. */
  function denyDuplicate(peerId) {
    const pid = peerId.toString();
    if (!authorizedPeers.has(pid)) return false;
    const conn = _boundConnection(pid);
    if (!conn || conn.status !== "open") { _bound.delete(pid); return false; }
    metrics.duplicate_connections_denied = (metrics.duplicate_connections_denied || 0) + 1;
    if (log) log.warn(`Refused a second connection for authorized peer ${pid.slice(0, 12)}`);
    return true;
  }

  function _close(c, why) {
    c.close().catch(() => { try { c.abort(new Error(why)); } catch { /* ignore */ } });
  }

  return {
    gater: {
      denyInboundEncryptedConnection: (peerId) => denyDuplicate(peerId),
      denyOutboundEncryptedConnection: (peerId) => denyDuplicate(peerId),
      denyInboundUpgradedConnection: (peerId) => denyDuplicate(peerId),
      denyOutboundUpgradedConnection: (peerId) => denyDuplicate(peerId),
    },
    /**
     * Bind an authorized peer to its handshake connection and close the
     * others. Returns how many others were closed, or -1 when trust stays on
     * an already-bound open connection (the newcomer is closed instead).
     */
    bind(peerIdStr, conn) {
      if (!conn || !conn.id) return 0;
      const current = _boundConnection(peerIdStr);
      if (current && current.status === "open" && current.id !== conn.id) {
        _close(conn, "duplicate");
        return -1;
      }
      _bound.set(peerIdStr, conn.id);
      const node = getNode();
      if (!node) return 0;
      let others = [];
      try { others = node.getConnections().filter((c) => c.remotePeer.toString() === peerIdStr && c.id !== conn.id); } catch { others = []; }
      for (const c of others) _close(c, "duplicate");
      return others.length;
    },
    /** True when `conn` belongs to an authorized peer but is not its bound connection. */
    isStrayConnection(conn) {
      const pid = conn && conn.remotePeer && conn.remotePeer.toString();
      if (!pid || !authorizedPeers.has(pid)) return false;
      const id = _bound.get(pid);
      return !!id && id !== conn.id;
    },
    isBound(peerIdStr, connId) { return !!connId && _bound.get(peerIdStr) === connId; },
    boundConnection: (peerIdStr) => _boundConnection(peerIdStr),
    /** Call on connection:close. True when it was the bound connection. */
    onConnectionClose(conn) {
      const pid = conn && conn.remotePeer && conn.remotePeer.toString();
      if (!pid || _bound.get(pid) !== conn.id) return false;
      _bound.delete(pid);
      return true;
    },
    forget(peerIdStr) { _bound.delete(peerIdStr); },
    size: () => _bound.size,
  };
}

module.exports = { createConnectionTrust };
