/**
 * @file @tip-protocol/node/src/middleware/operator-view.js
 * @description Who may see a node's internal detail (memory, peer timings,
 * consensus counters, diagnostics).
 *
 * TIP_METRICS_TOKEN set   -> only a request carrying it as a Bearer token.
 * TIP_METRICS_TOKEN unset -> everyone, except under NODE_ENV=production.
 *
 * The caller's address is never used: behind a tunnel or a reverse proxy every
 * request arrives from a local address.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const crypto = require("crypto");

// Constant-time bearer check; both sides hashed so length never leaks.
function bearerOk(header, token) {
  const presented = typeof header === "string" && header.startsWith("Bearer ") ? header.slice(7) : "";
  const a = crypto.createHash("sha256").update(presented).digest();
  const b = crypto.createHash("sha256").update(token).digest();
  return crypto.timingSafeEqual(a, b);
}

function isOperator(req, config) {
  const token = config && config.metricsToken;
  if (!token) return process.env.NODE_ENV !== "production";
  return bearerOk(req.headers.authorization, token);
}

function operatorOnly(config) {
  return (req, res, next) => {
    res.set("Cache-Control", "no-store");
    if (isOperator(req, config)) return next();
    return res.status(401).json({
      ok: false,
      status: 401,
      error: { message: "This page is for the node's operator", code: "OPERATOR_ONLY", request_id: req.id || null },
    });
  };
}

// One answer shared for `ms`, so a busy public page costs the node one build.
function shared(ms, build) {
  let at = -Infinity, value;
  return () => {
    const now = performance.now();
    if (now - at >= ms) { value = build(); at = now; }
    return value;
  };
}

module.exports = { bearerOk, isOperator, operatorOnly, shared };
