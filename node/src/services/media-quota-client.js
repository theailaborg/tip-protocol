"use strict";

// Monthly media allowance, enforced by asking the operator's billing service
// (POST /api/media-quota/check before bytes move, /record after they verified;
// X-TIP-Quota-Key auth). Opt-in through config.mediaQuota; disabled, uploads
// behave exactly as before. Fails open: a slow or down service never blocks an
// upload, a remembered answer for the TIP-ID decides only while it is fresh.
//
// The same service sets how many pages of a document a plan fingerprints
// (POST /api/doc-pages/check). That check fails open with no remembered answer.

const { nowMs } = require("../../../shared/time");
const { MEDIA_QUOTA_CLIENT } = require("../../../shared/constants");

function createMediaQuotaClient(opts = {}) {
  const url = String(opts.url ?? "").replace(/\/+$/, "");
  const key = opts.key ?? "";
  const timeoutMs = Number(opts.timeoutMs) || MEDIA_QUOTA_CLIENT.TIMEOUT_MS;
  const fetchImpl = opts.fetch ?? globalThis.fetch;
  const log = opts.log ?? console;
  const sleep = opts.sleep ?? (ms => new Promise(r => setTimeout(r, ms)));
  const now = opts.now ?? nowMs;
  const enabled = Boolean(url && key && typeof fetchImpl === "function");
  const lastKnown = new Map();   // tip_id -> { remaining_bytes, resets_at_ms, at }

  async function _post(path, body) {
    const ac = new AbortController();
    const timer = setTimeout(() => ac.abort(), timeoutMs);
    try {
      const res = await fetchImpl(`${url}${path}`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Accept": "application/json",
          "User-Agent": "TIP-Node/1.0",
          "X-TIP-Quota-Key": key,
        },
        body: JSON.stringify(body),
        signal: ac.signal,
      });
      const text = await res.text();
      let parsed = null;
      try { parsed = text ? JSON.parse(text) : null; } catch { /* keep null */ }
      if (!res.ok || !parsed) throw new Error(`HTTP ${res.status}`);
      return parsed;
    } finally {
      clearTimeout(timer);
    }
  }

  // Only a numeric remaining allowance is worth remembering. A billing
  // service with no monthly limit answers remaining_bytes null; remembering
  // that would make an outage refuse every upload (size <= null is false).
  function _remember(tipId, answer) {
    if (typeof answer.remaining_bytes !== "number") { lastKnown.delete(tipId); return; }
    if (lastKnown.size >= MEDIA_QUOTA_CLIENT.LAST_KNOWN_MAX) lastKnown.delete(lastKnown.keys().next().value);
    const resetsAtMs = typeof answer.resets_at === "number" ? answer.resets_at * 1000 : null;
    lastKnown.set(tipId, { remaining_bytes: answer.remaining_bytes, resets_at_ms: resetsAtMs, at: now() });
  }

  // A remembered answer is dropped once its month reset or it aged past the
  // TTL: a zero remaining from last month must not refuse this month's uploads.
  function _known(tipId) {
    const k = lastKnown.get(tipId);
    if (!k) return null;
    const t = now();
    if (t - k.at > MEDIA_QUOTA_CLIENT.LAST_KNOWN_TTL_MS || (k.resets_at_ms != null && t >= k.resets_at_ms)) {
      lastKnown.delete(tipId);
      return null;
    }
    return k;
  }

  /**
   * May this upload start? Resolves to the billing service's answer
   * ({allowed, used_bytes, allowance_bytes, remaining_bytes, resets_at, ...}),
   * or null when the client is disabled or the service could not be reached
   * and nothing fresh is known about this TIP-ID (meaning: let it through).
   */
  async function check({ tip_id, content_hash, size, tip_id_type }) {
    if (!enabled) return null;
    try {
      const body = { tip_id, content_hash, size };
      if (tip_id_type) body.tip_id_type = tip_id_type;
      const answer = await _post("/api/media-quota/check", body);
      if (typeof answer.allowed !== "boolean") throw new Error("malformed answer");
      _remember(tip_id, answer);
      return answer;
    } catch (err) {
      const known = _known(tip_id);
      log.warn?.(`media-quota check unavailable for ${tip_id}: ${err.message}${known ? " (using last known)" : " (allowing)"}`);
      if (!known) return null;
      return { allowed: size <= known.remaining_bytes, remaining_bytes: known.remaining_bytes, stale: true };
    }
  }

  /**
   * May a document of this many pages be fingerprinted? Resolves to the billing
   * service's answer ({allowed, pages, max_pages, enforced, from, reason}), or
   * null when the client is disabled or the service is unreachable, slow,
   * malformed or answers non-2xx (a VP without the endpoint answers 404),
   * which means let it through.
   */
  async function checkDocPages({ tip_id, pages }) {
    if (!enabled) return null;
    try {
      const answer = await _post("/api/doc-pages/check", { tip_id, pages });
      if (typeof answer.allowed !== "boolean") throw new Error("malformed answer");
      return answer;
    } catch (err) {
      log.warn?.(`doc-pages check unavailable for ${tip_id}: ${err.message} (allowing)`);
      return null;
    }
  }

  /**
   * How many emails may this TIP-ID sign a UTC month (node 2.9.8)? Resolves to
   * the billing service's answer ({limit, enforced, from, month, resets_at,
   * upgrade_url}, and for a licensed organization's people pool {org_tip_id,
   * limit, member_limit}, node 2.9.10), or null when the client is disabled or the service is
   * unreachable, slow, malformed or answers non-2xx (a VP without the
   * endpoint answers 404), which means let the email through. The node counts
   * the emails itself; the answer carries no count.
   */
  async function checkEmailSigns({ tip_id }) {
    if (!enabled) return null;
    try {
      const answer = await _post("/api/email-signs/check", { tip_id });
      if (typeof answer.limit !== "number" || typeof answer.enforced !== "boolean") throw new Error("malformed answer");
      return answer;
    } catch (err) {
      log.warn?.(`email-signs check unavailable for ${tip_id}: ${err.message} (allowing)`);
      return null;
    }
  }

  /** Count a verified upload. Never throws; retries in the background. */
  async function record({ tip_id, content_hash, size, media_id }) {
    if (!enabled) return false;
    const body = { tip_id, content_hash, size, media_id };
    const retries = MEDIA_QUOTA_CLIENT.RECORD_RETRY_MS;
    for (let attempt = 0; ; attempt++) {
      try {
        const answer = await _post("/api/media-quota/record", body);
        _remember(tip_id, answer);
        return true;
      } catch (err) {
        if (attempt >= retries.length) {
          log.error?.(`media-quota record lost for ${tip_id} ${content_hash} (${size} bytes): ${err.message}`);
          return false;
        }
        await sleep(retries[attempt]);
      }
    }
  }

  /**
   * The upload ended without a record (cancelled, failed at finalize, expired,
   * or refused after the size check): the billing service gives back the room
   * and any top-up credits it held for this file. One try, never throws; a
   * service without the endpoint (404) or a lost call just lets the hold lapse.
   */
  async function release({ tip_id, content_hash, started_at_ms }) {
    if (!enabled) return false;
    const body = { tip_id, content_hash };
    if (Number.isInteger(started_at_ms) && started_at_ms > 0) body.started_at_ms = started_at_ms;
    try {
      const answer = await _post("/api/media-quota/release", body);
      return !!(answer && answer.released);
    } catch (err) {
      log.warn?.(`media-quota release unavailable for ${tip_id} ${content_hash}: ${err.message}`);
      return false;
    }
  }

  return { enabled, check, record, release, checkDocPages, checkEmailSigns };
}

module.exports = { createMediaQuotaClient };
