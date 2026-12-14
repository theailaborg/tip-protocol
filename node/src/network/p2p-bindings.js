/**
 * @file @tip-protocol/node/src/network/p2p-bindings.js
 * @description Signed bindings between a node id and its libp2p peer id.
 *
 * Every node announces "node A uses peer id X" (its derived id or a secret one), signed
 * with A's ML-DSA node key, over gossip. Every node verifies the signature
 * against the registry and keeps the newest binding per node, so gossip that
 * A authors is recognised even where there is no direct link to A. A v2
 * handshake also proves a node's peer id first hand (recordProven).
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const fs = require("fs");
const path = require("path");
const { mldsaSign, mldsaVerify } = require("../../../shared/crypto");
const { nowMs } = require("../../../shared/time");
const { _writeAtomic } = require("./p2p-key-store");

const MAX_FUTURE_MS = 5 * 60 * 1000;
// Churn limit per node: a burst of CHURN_BURST changes (a restart or a move
// is never held back), then one per MIN_UPDATE_MS.
const MIN_UPDATE_MS = 30 * 1000;
const CHURN_BURST = 4;
const MAX_PENDING = 1024;

function bindingPayload({ chainId, genesisHash, nodeId, peerId, issuedAt }) {
  return "tip-p2p-binding\n" + JSON.stringify([chainId, genesisHash, nodeId, peerId, Number(issuedAt)]);
}

function signBinding({ chainId, genesisHash, nodeId, peerId, privateKey, issuedAt = nowMs() }) {
  return { nodeId, peerId, issuedAt, signature: mldsaSign(bindingPayload({ chainId, genesisHash, nodeId, peerId, issuedAt }), privateKey) };
}

/**
 * Verify a binding. `author` (optional) is the gossip author peer id, which
 * must equal the bound peer id: a node announces its own id itself.
 * @returns {{ ok: boolean, error?: string }}
 */
function verifyBinding(b, { chainId, genesisHash, getNodeKey, author, now = nowMs() }) {
  if (!b || !b.nodeId || !b.peerId || !b.signature) return { ok: false, error: "incomplete" };
  if (!Number.isFinite(Number(b.issuedAt)) || Number(b.issuedAt) <= 0) return { ok: false, error: "bad issued_at" };
  if (Number(b.issuedAt) > now + MAX_FUTURE_MS) return { ok: false, error: "issued in the future" };
  if (author != null && author !== b.peerId) return { ok: false, error: "author is not the bound peer" };
  const key = getNodeKey(b.nodeId);
  if (!key) return { ok: false, error: "node not in registry" };
  const payload = bindingPayload({ chainId, genesisHash, nodeId: b.nodeId, peerId: b.peerId, issuedAt: b.issuedAt });
  if (!mldsaVerify(payload, b.signature, key)) return { ok: false, error: "bad signature" };
  return { ok: true };
}

/**
 * In-memory store of the newest verified binding per node, persisted to disk.
 * @param {Object} o
 * @param {string}   o.chainId
 * @param {string}   o.genesisHash
 * @param {Function} o.getNodeKey      nodeId -> ML-DSA public key or null
 * @param {Function} [o.derivedPeerId] async nodeId -> derived peer id
 * @param {string}   [o.file]          persistence path (none = memory only)
 */
function createBindingStore({ chainId, genesisHash, getNodeKey, derivedPeerId = null, file = null, minUpdateMs = MIN_UPDATE_MS }) {
  const _byNode = new Map();     // nodeId -> newest verified { nodeId, peerId, issuedAt, signature }
  const _proven = new Map();     // nodeId -> { peerId, at } proven by our own v2 handshake
  const _derived = new Map();    // nodeId -> derived peer id (cache)
  const _tokens = new Map();     // nodeId -> { n, at } churn allowance
  let _pending = [];             // loaded from disk before the registry knew the node
  let _saveTimer = null;

  function _save() {
    if (!file) return;
    try { _writeAtomic(file, Buffer.from(JSON.stringify([..._byNode.values(), ..._pending]))); } catch { /* reported by caller metrics */ }
  }
  function _scheduleSave() {
    if (!file || _saveTimer) return;
    _saveTimer = setTimeout(() => { _saveTimer = null; _save(); }, 1000);
    if (_saveTimer.unref) _saveTimer.unref();
  }

  async function _derivedOf(nodeId) {
    if (!derivedPeerId) return null;
    let p = _derived.get(nodeId);
    if (!p) { try { p = await derivedPeerId(nodeId); _derived.set(nodeId, p); } catch { return null; } }
    return p;
  }

  /**
   * The peer id that currently speaks for a node: the newer of its signed
   * binding (its own clock) and our own v2 proof (our clock). A v2 proof
   * needs the node's private key, so it is as strong as a binding, and it
   * lets a node that went back to its derived key be heard again at once.
   */
  function _current(nodeId) {
    const b = _byNode.get(nodeId); const p = _proven.get(nodeId);
    if (b && p) return Number(p.at) > Number(b.issuedAt) ? p.peerId : b.peerId;
    return (b && b.peerId) || (p && p.peerId) || null;
  }

  /** Add a binding if it verifies, is newer than the one held and not too soon after it. */
  function add(b, { author, now = nowMs() } = {}) {
    const v = verifyBinding(b, { chainId, genesisHash, getNodeKey, author, now });
    if (!v.ok) return { ...v, unknown: v.error === "node not in registry" };
    const cur = _byNode.get(b.nodeId);
    if (cur && Number(cur.issuedAt) === Number(b.issuedAt) && cur.peerId === b.peerId) return { ok: true, same: true };
    if (cur && Number(cur.issuedAt) >= Number(b.issuedAt)) return { ok: true, stale: true };
    // A registered node changing its binding over and over costs every node
    // a signature check and a disk write; it gets a small burst, then a rate.
    if (cur && minUpdateMs > 0) {
      const tk = _tokens.get(b.nodeId) || { n: CHURN_BURST, at: now };
      const n = Math.min(CHURN_BURST, tk.n + Math.floor(Math.max(0, now - tk.at) / minUpdateMs));
      const at = n > tk.n ? now : tk.at;
      if (n < 1) { _tokens.set(b.nodeId, { n, at }); return { ok: true, limited: true }; }
      _tokens.set(b.nodeId, { n: n - 1, at });
    }
    _byNode.set(b.nodeId, { nodeId: b.nodeId, peerId: b.peerId, issuedAt: Number(b.issuedAt), signature: b.signature });
    _scheduleSave();
    return { ok: true, updated: true };
  }

  return {
    add,
    /** Load persisted bindings, re-verifying each; unknown nodes wait for the registry. */
    load() {
      if (!file) return 0;
      let list = [];
      try { list = JSON.parse(fs.readFileSync(file, "utf8")); } catch { return 0; }
      let n = 0;
      for (const b of Array.isArray(list) ? list : []) {
        const v = verifyBinding(b, { chainId, genesisHash, getNodeKey });
        if (v.ok) {
          const cur = _byNode.get(b.nodeId);
          if (!cur || Number(cur.issuedAt) < Number(b.issuedAt)) { _byNode.set(b.nodeId, { nodeId: b.nodeId, peerId: b.peerId, issuedAt: Number(b.issuedAt), signature: b.signature }); n++; }
        } else if (v.error === "node not in registry" && _pending.length < MAX_PENDING) _pending.push(b);
      }
      return n;
    },
    /** Re-verify bindings loaded before the registry knew their node. */
    retryPending() {
      if (!_pending.length) return 0;
      const still = []; let n = 0;
      for (const b of _pending) {
        const r = add(b, { now: nowMs() + minUpdateMs });   // a loaded binding is not churn
        if (r.unknown) still.push(b); else if (r.updated) n++;
      }
      _pending = still;
      return n;
    },
    pendingCount: () => _pending.length,
    flush() { if (_saveTimer) { clearTimeout(_saveTimer); _saveTimer = null; } _save(); },
    recordProven(nodeId, peerId, at = nowMs()) { if (nodeId && peerId) _proven.set(nodeId, { peerId, at }); },
    get(nodeId) { return _byNode.get(nodeId) || null; },
    /** Peer ids a registered node may author gossip from: only its current one. */
    async peerIdsFor(nodeId) {
      const cur = _current(nodeId);
      if (cur) return new Set([cur]);
      const d = await _derivedOf(nodeId);
      return new Set(d ? [d] : []);
    },
    /** True when the node's current peer id is not its derived one (v1 is never accepted for it). */
    async isMigrated(nodeId) {
      const cur = _current(nodeId);
      if (!cur) return false;
      return cur !== await _derivedOf(nodeId);
    },
    all: () => [..._byNode.values()],
    size: () => _byNode.size,
  };
}

module.exports = { signBinding, verifyBinding, bindingPayload, createBindingStore, MAX_FUTURE_MS, MIN_UPDATE_MS, CHURN_BURST };
