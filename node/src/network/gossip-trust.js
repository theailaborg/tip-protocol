/**
 * @file @tip-protocol/node/src/network/gossip-trust.js
 * @description Which gossip a node accepts and passes on.
 *
 * A message is accepted when the connection that delivered it completed the
 * TIP handshake and its author is a registered node. This lets consensus
 * gossip cross a missing direct link through a mutual neighbor, while nothing
 * from an unauthenticated connection is accepted or forwarded. Message content
 * is still verified by consensus (ML-DSA on every batch, ack and certificate).
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const { nowMs } = require("../../../shared/time");

// gossipsub TopicValidatorResult values (string enum in @libp2p/interface).
const RESULT = Object.freeze({ Accept: "accept", Ignore: "ignore" });

/**
 * Set of libp2p peer ids belonging to registered nodes, refreshed in the
 * background. Without a registry source (tools, tests) every author passes.
 * Until the first load completes, every author passes too (boot window only;
 * the delivering connection is still checked).
 *
 * @param {Object} o
 * @param {Function} [o.getRegisteredNodeIds]  () => string[] active node ids
 * @param {Function} [o.derivePeerId]          async (nodeId) => peerId string (derived keys only)
 * @param {Function} [o.peerIdsForNode]        async (nodeId) => Iterable<peerId> (secret keys and
 *                                             bindings); takes precedence over derivePeerId
 * @param {number}   [o.refreshMs=30000]
 * @param {number}   [o.unknownRefreshDebounceMs=2000]
 */
function createRegisteredAuthors({ getRegisteredNodeIds, derivePeerId, peerIdsForNode, refreshMs = 30000, unknownRefreshDebounceMs = 2000 }) {
  let _set = null;
  let _timer = null;
  let _pending = null;
  let _lastRefreshAt = 0;
  const _derived = new Map();   // nodeId -> peerId (never changes)
  const hasSource = typeof getRegisteredNodeIds === "function";

  function refresh() {
    if (!hasSource) return Promise.resolve();
    if (_pending) return _pending;
    _lastRefreshAt = nowMs();
    _pending = (async () => {
      let ids = [];
      try { ids = getRegisteredNodeIds() || []; } catch { return; }   // keep the last good set
      const next = new Set();
      for (const id of ids) {
        if (typeof peerIdsForNode === "function") {
          // Bindings can change (a node moving to a secret key), so ask each time.
          try { for (const p of await peerIdsForNode(id)) next.add(p); } catch { /* skip */ }
          continue;
        }
        // A derived peer id never changes, so each is derived once.
        let peerId = _derived.get(id);
        if (!peerId) {
          try { peerId = await derivePeerId(id); _derived.set(id, peerId); } catch { continue; }
        }
        next.add(peerId);
      }
      _set = next;
    })().finally(() => { _pending = null; });
    return _pending;
  }

  function hasNow(peerId) {
    if (!hasSource || _set === null) return true;
    return _set.has(peerId);
  }

  return {
    async start() {
      await refresh();
      if (hasSource && refreshMs > 0) {
        _timer = setInterval(() => { refresh().catch(() => { }); }, refreshMs);
        if (_timer.unref) _timer.unref();
      }
    },
    stop() { if (_timer) clearInterval(_timer); _timer = null; },
    hasNow,
    /**
     * True when `peerId` belongs to a registered node. On a miss, waits for
     * one registry refresh (at most one per debounce window, shared by every
     * caller) and checks again, so a node registered moments ago is accepted
     * on its first message.
     */
    async has(peerId) {
      if (hasNow(peerId)) return true;
      if (_pending) { await _pending; return hasNow(peerId); }
      if (nowMs() - _lastRefreshAt >= unknownRefreshDebounceMs) { await refresh(); return hasNow(peerId); }
      return false;
    },
    size: () => (_set ? _set.size : 0),
    refresh,
  };
}

/**
 * Build a gossipsub topic validator.
 *
 * gossipsub records a message as seen before validators run, so an ignored
 * copy would block a genuine copy arriving later from an authorized peer. On
 * ignore we clear the seen mark, synchronously, before any await.
 *
 * @param {Object} o
 * @param {Function} o.isAuthorizedSource  (peerIdStr) => boolean
 * @param {Object}   o.authors             createRegisteredAuthors() instance
 * @param {Object}   o.pubsub              gossipsub instance (msgIdFn, msgIdToStrFn, seenCache)
 * @param {Function} [o.onIgnored]         (reason) => void
 * @param {Function} [o.onForgetFailed]    () => void
 */
/** Returns forgetNow(msg): clears gossipsub's seen mark for msg, synchronously when it can. */
function makeSeenForgetter(pubsub, onForgetFailed = () => { }) {
  function _delete(id) {
    const key = typeof pubsub.msgIdToStrFn === "function" ? pubsub.msgIdToStrFn(id) : String(id);
    const entries = pubsub.seenCache && pubsub.seenCache.entries;
    if (entries && typeof entries.delete === "function") entries.delete(key);
    else onForgetFailed();
  }
  function forgetNow(msg) {
    try {
      const id = pubsub.msgIdFn(msg);
      if (id && typeof id.then === "function") {
        // Async id function: best effort after the await.
        id.then((v) => _delete(v)).catch(() => onForgetFailed());
        return;
      }
      _delete(id);
    } catch { onForgetFailed(); }
  }
  return forgetNow;
}

function createGossipValidator({ isAuthorizedSource, authors, pubsub, onIgnored = () => { }, onForgetFailed = () => { } }) {
  const forgetNow = makeSeenForgetter(pubsub, onForgetFailed);
  return async function validate(propagationSource, msg) {
    const source = propagationSource ? propagationSource.toString() : "";
    if (!isAuthorizedSource(source)) {
      forgetNow(msg);
      onIgnored("unauthorized_source");
      return RESULT.Ignore;
    }
    const author = msg && msg.from ? msg.from.toString() : "";
    if (author && authors.hasNow(author)) return RESULT.Accept;
    if (author && await authors.has(author)) return RESULT.Accept;
    forgetNow(msg);
    onIgnored("unregistered_author");
    return RESULT.Ignore;
  };
}

/**
 * An accepted message that consensus would drop as stale is not forwarded: a copy that
 * arrives after gossipsub's seen window counts as new, so a slow link's backlog would
 * reach every node again. Its seen mark stays, so later copies are dropped as duplicates.
 * @param {Function} o.getStaleCheck  () => ((topic, data) => boolean) | null
 */
function withStaleFilter(validate, { getStaleCheck, onStale = () => { } }) {
  return async function validateFresh(propagationSource, msg) {
    const result = await validate(propagationSource, msg);
    if (result !== RESULT.Accept) return result;
    const isStale = getStaleCheck();
    if (!isStale) return result;
    let stale = false;
    try { stale = isStale(msg.topic, msg.data) === true; } catch { stale = false; }
    if (!stale) return result;
    onStale(msg.topic);
    return RESULT.Ignore;
  };
}

/**
 * The validator relies on two gossipsub internals (msgIdFn and
 * seenCache.entries) and on there being no second dedup cache (fastMsgIdFn).
 * The dependency is pinned; this makes a silent change visible at boot.
 * @returns {string[]} problems found (empty when all is in place)
 */
function checkGossipsubInternals(pubsub) {
  const problems = [];
  if (!pubsub || typeof pubsub.msgIdFn !== "function") problems.push("msgIdFn missing");
  if (!pubsub || typeof pubsub.msgIdToStrFn !== "function") problems.push("msgIdToStrFn missing");
  const e = pubsub && pubsub.seenCache && pubsub.seenCache.entries;
  if (!e || typeof e.delete !== "function") problems.push("seenCache.entries missing");
  if (!pubsub || !(pubsub.topicValidators instanceof Map)) problems.push("topicValidators missing");
  if (pubsub && pubsub.fastMsgIdFn != null) problems.push("fastMsgIdFn set (second dedup cache not cleared)");
  if (!pubsub || !(pubsub.streamsOutbound instanceof Map)) problems.push("streamsOutbound missing");
  if (!pubsub || typeof pubsub.createOutboundStream !== "function") problems.push("createOutboundStream missing");
  return problems;
}

module.exports = { createRegisteredAuthors, createGossipValidator, withStaleFilter, makeSeenForgetter, checkGossipsubInternals, RESULT };
