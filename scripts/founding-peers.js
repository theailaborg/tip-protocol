/**
 * @file scripts/founding-peers.js
 * @description Bootstrap peers for a generated node env: the p2p address of every
 * active founding node, from the target node's /v1/nodes and each founding node's
 * /health. Used by register-node.js, so a new node can dial all of them at start.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

/**
 * An address without its /p2p/<peer id> part. The handshake proves which node
 * answers, so the entry stays valid when that node changes its network key
 * (TIP_P2P_KEY_MODE=secret).
 */
function addressOnly(addr) {
  return String(addr || "").replace(/\/p2p\/[^/]+$/, "");
}

function bootstrapAddrOf(health) {
  const h = health && health.data ? health.data : health;
  return addressOnly((h && h.p2p && h.p2p.bootstrap_addr) || "");
}

function sameOrigin(a, b) {
  try { return new URL(a).origin === new URL(b).origin; } catch { return false; }
}

/**
 * @param {{ nodeUrl: string, targetHealth: object, get: (url: string) => Promise<object> }} opts
 * @returns {Promise<{ peers: string[], founding: string[], missing: string[], listed: boolean }>}
 *   peers: target node first, then the other founding nodes. missing: founding
 *   endpoints that gave no address. listed: false when /v1/nodes could not be read.
 */
async function collectFoundingPeers({ nodeUrl, targetHealth, get }) {
  const targetAddr = bootstrapAddrOf(targetHealth);
  let rows = null;
  try {
    const res = await get(`${nodeUrl}/v1/nodes`);
    const data = res && res.data !== undefined ? res.data : res;
    rows = Array.isArray(data) ? data : (data && Array.isArray(data.nodes) ? data.nodes : null);
  } catch { /* falls back to the target node alone */ }
  if (!rows) return { peers: targetAddr ? [targetAddr] : [], founding: [], missing: [], listed: false };

  const founding = rows
    .filter((n) => n.founding && n.status === "active" && n.api_endpoint)
    .map((n) => n.api_endpoint.replace(/\/+$/, ""))
    .sort();
  const peers = targetAddr ? [targetAddr] : [];
  const missing = [];
  for (const endpoint of founding) {
    if (sameOrigin(endpoint, nodeUrl)) {
      if (!targetAddr) missing.push(endpoint);
      continue;
    }
    let addr = "";
    try { addr = bootstrapAddrOf(await get(`${endpoint}/health`)); } catch { /* reported in missing */ }
    if (!addr) missing.push(endpoint);
    else if (!peers.includes(addr)) peers.push(addr);
  }
  return { peers, founding, missing, listed: true };
}

module.exports = { collectFoundingPeers, bootstrapAddrOf, addressOnly };
