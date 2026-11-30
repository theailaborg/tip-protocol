"use strict";

// Reads an optional X-TIP-API-Key header on /v1 requests and, when the
// operator's billing service confirms it, sets req.tipApiKey = { id, org,
// limit } for the rate limiter and the lookup meter. A request without a key
// is served exactly as before. A key the service refused is answered 401 so
// the caller notices; a key that cannot be checked (no billing service, the
// service down) is ignored and the request is served as keyless.

const { API_KEY_RE } = require("../services/api-key-client");

const HEADER = "x-tip-api-key";

function _refuse(req, res, message) {
  res.status(401).json({
    ok: false,
    status: 401,
    error: { message, code: "api_key_invalid", request_id: req.id || null },
  });
}

function createApiKeyMiddleware({ client }) {
  return async function apiKey(req, res, next) {
    const raw = req.headers[HEADER];
    if (raw === undefined || !client || !client.enabled) return next();
    if (typeof raw !== "string" || !API_KEY_RE.test(raw)) {
      return _refuse(req, res, "X-TIP-API-Key is not a TIP API key (tipk_ followed by 32 to 64 letters or digits).");
    }
    let answer = null;
    try { answer = await client.check(raw); } catch { answer = null; }
    if (answer && answer.valid === false) {
      return _refuse(req, res, "This API key is not valid. Check it with the service that issued it, or send the request without it.");
    }
    if (answer && answer.valid) {
      req.tipApiKey = { id: answer.key_id, org: answer.org_tip_id, limit: answer.rate_limit_per_min };
    }
    return next();
  };
}

module.exports = { createApiKeyMiddleware, API_KEY_HEADER: HEADER };
