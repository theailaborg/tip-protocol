/**
 * @file @tip-protocol/node/src/lib/record-shape.js
 * @description One fixed limit on the shape of a record, the same on every
 * machine: how deep it nests, and that its numbers are finite. Counted with a
 * loop, so the answer never depends on the stack a process has left.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

// Records nest a few levels; this leaves ample room.
const MAX_NESTING = 64;
// A body becomes part of a record, a few levels further down.
const MAX_BODY_NESTING = MAX_NESTING - 8;

/**
 * @param {*} value  Parsed JSON
 * @param {number} [max]
 * @returns {string|null}  What is wrong with it, or null
 */
function valueProblem(value, max = MAX_NESTING) {
  let level = [value];
  for (let depth = 0; level.length > 0; depth++) {
    const next = [];
    for (const v of level) {
      if (typeof v === "number" && !Number.isFinite(v)) return "holds a number that is not finite";
      if (!v || typeof v !== "object") continue;
      if (depth >= max) return `nests deeper than ${max} levels`;
      const kids = Array.isArray(v) ? v : Object.values(v);
      for (const k of kids) {
        if (typeof k === "number" ? !Number.isFinite(k) : k && typeof k === "object") next.push(k);
      }
    }
    level = next;
  }
  return null;
}

/** Express middleware, right after the JSON parser. */
function bodyShape(req, _res, next) {
  const problem = valueProblem(req.body, MAX_BODY_NESTING);
  next(problem ? { status: 400, code: "body_shape_invalid", error: `Request body ${problem}` } : undefined);
}

module.exports = { MAX_NESTING, MAX_BODY_NESTING, valueProblem, bodyShape };
