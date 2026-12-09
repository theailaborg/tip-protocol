/**
 * @file @tip-protocol/node/src/routes/oversight.js
 * @description GET /v1/oversight: the operator's read-only view of every
 * adjudication seat (reviews, juries, expert panels), for the VP's internal
 * oversight dashboard.
 *
 * Always behind TIP_OVERSIGHT_TOKEN. Each field is public one case at a time,
 * but a single list of every juror seated on every live case is not something
 * to hand out, so the route answers 403 when the node has no token and 401
 * without the right one.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const express = require("express");
const crypto = require("crypto");
const { asyncHandler } = require("../middleware/error-handler");

// Constant-time bearer check; both sides hashed so length never leaks.
function _bearerOk(header, token) {
  const presented = typeof header === "string" && header.startsWith("Bearer ") ? header.slice(7) : "";
  const a = crypto.createHash("sha256").update(presented).digest();
  const b = crypto.createHash("sha256").update(token).digest();
  return crypto.timingSafeEqual(a, b);
}

function createRouter({ oversightService, config }) {
  const router = express.Router();

  router.get("/oversight", asyncHandler((req, res) => {
    res.set("Cache-Control", "no-store");
    const token = config && config.oversightToken;
    if (!token) {
      return res.status(403).json({ error: "Oversight needs TIP_OVERSIGHT_TOKEN on this node", code: "not_configured" });
    }
    if (!_bearerOk(req.headers.authorization, token)) {
      return res.status(401).json({ error: "unauthorized", code: "unauthorized" });
    }
    res.json(oversightService.snapshot());
  }));

  return router;
}

module.exports = { createRouter };
