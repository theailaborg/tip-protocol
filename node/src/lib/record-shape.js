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

const { isPlain } = require("./db-text");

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

// Record fields kept in columns of their own, with the longest value a column holds.
const COLUMN_TEXT = {
  profile_url: 2048, handle: 255, creator_name: Infinity, decision_note: Infinity, recusal_reason: Infinity,
  content_type_hint: 16, prescan_status: 16, prescan_tier: 16, prescan_assigned_node_id: 512,
};

/** What is wrong with one such field, or null. Absent is fine. */
function textProblem(field, v) {
  if (v == null) return null;
  if (typeof v !== "string") return `${field} must be text`;
  if (!isPlain(v)) return `${field} holds a character that cannot be stored`;
  if (v.length > COLUMN_TEXT[field]) return `${field} is longer than ${COLUMN_TEXT[field]} characters`;
  return null;
}

/** Everything a node checks before it takes a new record in. */
function recordShapeProblem(tx) {
  const problem = valueProblem(tx);
  if (problem || !tx || !tx.data || typeof tx.data !== "object") return problem;
  for (const field of Object.keys(COLUMN_TEXT)) {
    const p = textProblem(field, tx.data[field]);
    if (p) return p;
  }
  return null;
}

// A number past the largest a machine holds needs three digits of exponent, or a long run of digits.
const MAYBE_TOO_LARGE = /[eE]\+?\d{3}|\d{100}/;

/**
 * JSON.parse for what a peer sent. A number too large to hold reads as null, which is what
 * it becomes once written as JSON again: every node holds the same, first hand or passed on.
 */
function parsePeerJson(text) {
  if (!MAYBE_TOO_LARGE.test(text)) return JSON.parse(text);
  const top = { value: JSON.parse(text) };
  // A loop, not a reviver function: a reviver recurses, and how deep it gets differs per machine.
  const open = [top];
  while (open.length > 0) {
    const o = open.pop();
    for (const k of Object.keys(o)) {
      const v = o[k];
      if (v === Infinity || v === -Infinity) o[k] = null;
      else if (v !== null && typeof v === "object") open.push(v);
    }
  }
  return top.value;
}

/** Express middleware, right after the JSON parser. */
function bodyShape(req, _res, next) {
  const problem = valueProblem(req.body, MAX_BODY_NESTING);
  next(problem ? { status: 400, code: "body_shape_invalid", error: `Request body ${problem}` } : undefined);
}

module.exports = { MAX_NESTING, MAX_BODY_NESTING, valueProblem, textProblem, recordShapeProblem, parsePeerJson, bodyShape };
