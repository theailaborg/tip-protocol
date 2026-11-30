"use strict";

// API keys for automated lookups, checked against the operator's billing
// service. The node never sees a key list and never sends a key: it sends the
// key's SHA-256 and gets back whether it is valid, its id, the owning
// organization and, optionally, a per-minute limit.
//
// Opt-in, same channel as the media allowance. With TIP_API_KEYS_URL (or
// TIP_MEDIA_QUOTA_URL) unset the client is disabled and a sent key is
// ignored: the request is served as a keyless one. The AI Lab's nodes point
// it at the Verification Portal (POST /api/api-keys/check, X-TIP-Quota-Key).
//
// If the billing service is slow or down, the last known answer for that key
// is used; without one the request is served as keyless, never refused.
//
// Env: TIP_API_KEYS_URL, TIP_API_KEYS_KEY (default to the TIP_MEDIA_QUOTA_
//      values), TIP_API_KEYS_TIMEOUT_MS (default 1500).

const crypto = require("crypto");
const { nowMs } = require("../../../shared/time");

const API_KEY_RE = /^tipk_[A-Za-z0-9]{32,64}$/;
const DEFAULT_TIMEOUT_MS = 1500;
const VALID_FRESH_MS = 5 * 60 * 1000;
const INVALID_FRESH_MS = 60 * 1000;
const FAILED_RETRY_MS = 30 * 1000;
const KNOWN_MAX = 10000;

function hashKey(raw) {
  return crypto.createHash("sha256").update(raw, "utf8").digest("hex");
}

function createApiKeyClient(opts = {}) {
  const url = String(opts.url ?? process.env.TIP_API_KEYS_URL ?? process.env.TIP_MEDIA_QUOTA_URL ?? "").replace(/\/+$/, "");
  const key = opts.key ?? process.env.TIP_API_KEYS_KEY ?? process.env.TIP_MEDIA_QUOTA_KEY ?? "";
  const timeoutMs = Number(opts.timeoutMs ?? process.env.TIP_API_KEYS_TIMEOUT_MS ?? DEFAULT_TIMEOUT_MS) || DEFAULT_TIMEOUT_MS;
  const fetchImpl = opts.fetch ?? globalThis.fetch;
  const log = opts.log ?? console;
  const now = opts.now ?? nowMs;
  const enabled = Boolean(url && key && typeof fetchImpl === "function");
  const known = new Map();      // key hash -> { answer, at }, least recently used first
  const inFlight = new Map();   // key hash -> Promise
  const failedAt = new Map();   // key hash -> when the service last failed for it

  function _remember(h, answer) {
    known.delete(h);
    if (known.size >= KNOWN_MAX) known.delete(known.keys().next().value);
    known.set(h, { answer, at: now() });
  }

  function _normalize(raw) {
    if (!raw || typeof raw.valid !== "boolean") throw new Error("malformed answer");
    if (!raw.valid) return { valid: false };
    const id = typeof raw.key_id === "string" && /^[A-Za-z0-9_-]{1,64}$/.test(raw.key_id) ? raw.key_id : null;
    if (!id) throw new Error("malformed answer");
    const limit = Number(raw.rate_limit_per_min);
    return {
      valid: true,
      key_id: id,
      org_tip_id: typeof raw.org_tip_id === "string" ? raw.org_tip_id : null,
      rate_limit_per_min: Number.isInteger(limit) && limit > 0 ? limit : null,
    };
  }

  async function _post(h) {
    const ac = new AbortController();
    const timer = setTimeout(() => ac.abort(), timeoutMs);
    try {
      const res = await fetchImpl(`${url}/api/api-keys/check`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Accept": "application/json",
          "User-Agent": "TIP-Node/1.0",
          "X-TIP-Quota-Key": key,
        },
        body: JSON.stringify({ key_hash: h }),
        signal: ac.signal,
      });
      const text = await res.text();
      let parsed = null;
      try { parsed = text ? JSON.parse(text) : null; } catch { /* keep null */ }
      if (!res.ok || !parsed) throw new Error(`HTTP ${res.status}`);
      return _normalize(parsed);
    } finally {
      clearTimeout(timer);
    }
  }

  /**
   * { valid: true, key_id, org_tip_id, rate_limit_per_min } for a good key,
   * { valid: false } for a key the service refused, null when it cannot be
   * told (service off, down, or a malformed key). Never throws.
   */
  async function check(rawKey) {
    if (!enabled || typeof rawKey !== "string" || !API_KEY_RE.test(rawKey)) return null;
    const h = hashKey(rawKey);
    const k = known.get(h);
    if (k && now() - k.at < (k.answer.valid ? VALID_FRESH_MS : INVALID_FRESH_MS)) return k.answer;
    const failed = failedAt.get(h);
    if (failed !== undefined && now() - failed < FAILED_RETRY_MS) return k ? k.answer : null;
    if (inFlight.has(h)) return inFlight.get(h);
    const p = _post(h).then((answer) => {
      failedAt.delete(h);
      _remember(h, answer);
      return answer;
    }, (err) => {
      if (failedAt.size >= KNOWN_MAX) failedAt.delete(failedAt.keys().next().value);
      failedAt.set(h, now());
      log.warn?.(`api key check unavailable: ${err.message}${k ? " (using last known)" : " (served as keyless)"}`);
      return k ? k.answer : null;
    }).finally(() => inFlight.delete(h));
    inFlight.set(h, p);
    return p;
  }

  return { enabled, check };
}

module.exports = { createApiKeyClient, hashKey, API_KEY_RE };
