"use strict";

// Callers trusted for a higher content lookup limit: the Verification Portal
// answers for many visitors from one address and enforces each visitor's own
// limit itself, so per-IP limits on the node would cap every visitor together.
//
// Trust needs both: the raw socket address (never X-Forwarded-For) is listed in
// TIP_LOOKUP_TRUSTED_CALLERS, and the X-TIP-Lookup-Key header equals
// TIP_LOOKUP_TRUSTED_SECRET (constant-time). Never for a request that came
// through Cloudflare. The secret matters because a listed range can include
// other hosts (a shared Docker network, the bridge gateway for connections from
// the node's own host); list the portal's single address (a /32) where possible.

const net = require("net");
const crypto = require("crypto");

const SECRET_RE = /^[A-Za-z0-9_-]{32,128}$/;

function parseTrustedSecret(raw) {
  if (raw === undefined || raw === null || raw === "") return null;
  if (!SECRET_RE.test(String(raw))) throw new Error("TIP_LOOKUP_TRUSTED_SECRET must be 32 to 128 letters, digits, - or _");
  return crypto.createHash("sha256").update(String(raw)).digest();
}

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

// secretHash: sha256 of TIP_LOOKUP_TRUSTED_SECRET (parseTrustedSecret). With no
// secret configured nobody is trusted, whatever the address list says.
function isTrustedCaller(list, req, secretHash) {
  if (!list || !req || !secretHash) return false;
  const h = req.headers || {};
  if (h["cf-ray"] || h["cf-connecting-ip"]) return false;
  const given = h["x-tip-lookup-key"];
  if (typeof given !== "string" || !given) return false;
  const givenHash = crypto.createHash("sha256").update(given).digest();
  if (!crypto.timingSafeEqual(givenHash, secretHash)) return false;
  const a = _socketAddress(req);
  const type = net.isIPv4(a) ? "ipv4" : net.isIPv6(a) ? "ipv6" : null;
  return !!type && list.check(a, type);
}

// Rate-limit key for a keyless caller: an IPv6 address counts by its /64 (one
// subscriber's allocation), so rotating addresses inside it gains nothing.
function clientKey(ip) {
  const a = String(ip || "");
  if (a.startsWith("::ffff:") && net.isIPv4(a.slice(7))) return a.slice(7);
  if (!net.isIPv6(a)) return a;
  const full = _expandV6(a);
  return full ? full.slice(0, 4).join(":") + "::/64" : a;
}

function _expandV6(a) {
  const [head, tail] = a.split("::");
  if (a.split("::").length > 2) return null;
  const h = head ? head.split(":") : [];
  const t = tail !== undefined ? (tail ? tail.split(":") : []) : [];
  if (tail === undefined && h.length !== 8) return null;
  const fill = tail === undefined ? [] : new Array(8 - h.length - t.length).fill("0");
  return [...h, ...fill, ...t].map((x) => (x || "0").toLowerCase());
}

module.exports = { parseTrustedCallers, parseTrustedSecret, isTrustedCaller, socketAddress: _socketAddress, clientKey };
