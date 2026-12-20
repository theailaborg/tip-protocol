"use strict";

// Callers trusted for a higher content lookup limit: the Verification Portal
// answers for many visitors from one address and enforces each visitor's own
// limit itself, so per-IP limits on the node would cap every visitor together.
//
// Trust is decided on the raw socket address (never X-Forwarded-For) and never
// for a request that came through Cloudflare, so it cannot be claimed from the
// internet. TIP_LOOKUP_TRUSTED_CALLERS lists addresses or CIDR ranges, for
// example the portal's private address on the nodes' network.

const net = require("net");

function parseTrustedCallers(raw) {
  if (!raw || !String(raw).trim()) return null;
  const list = new net.BlockList();
  for (const part of String(raw).split(",").map((s) => s.trim()).filter(Boolean)) {
    const [addr, bitsRaw] = part.split("/");
    const type = net.isIPv4(addr) ? "ipv4" : net.isIPv6(addr) ? "ipv6" : null;
    if (!type) throw new Error(`TIP_LOOKUP_TRUSTED_CALLERS: "${part}" is not an IP address or CIDR range`);
    if (bitsRaw === undefined) { list.addAddress(addr, type); continue; }
    const bits = Number(bitsRaw);
    const max = type === "ipv4" ? 32 : 128;
    if (!Number.isInteger(bits) || bits < (type === "ipv4" ? 8 : 32) || bits > max) {
      throw new Error(`TIP_LOOKUP_TRUSTED_CALLERS: "${part}" is too wide or malformed (at least /8 for IPv4, /32 for IPv6)`);
    }
    list.addSubnet(addr, bits, type);
  }
  return list;
}

function _socketAddress(req) {
  let a = (req.socket && req.socket.remoteAddress) || "";
  if (a.startsWith("::ffff:") && net.isIPv4(a.slice(7))) a = a.slice(7);
  return a;
}

function isTrustedCaller(list, req) {
  if (!list || !req) return false;
  const h = req.headers || {};
  if (h["cf-ray"] || h["cf-connecting-ip"]) return false;
  const a = _socketAddress(req);
  const type = net.isIPv4(a) ? "ipv4" : net.isIPv6(a) ? "ipv6" : null;
  return !!type && list.check(a, type);
}

module.exports = { parseTrustedCallers, isTrustedCaller, socketAddress: _socketAddress };
