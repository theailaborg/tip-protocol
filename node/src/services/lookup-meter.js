/**
 * @file @tip-protocol/node/src/services/lookup-meter.js
 * @description Counts public lookups on this node by type, by the TIP-ID that
 * owns the record looked up, and by API key, per UTC day. Node-local and off
 * the DAG: nothing here is gossiped or part of consensus.
 *
 * Types: "tipid" (TIP-ID resolution), "ctid" (content record resolution),
 * "similar" (near-similar content search), "history" (identity history and
 * activity), "content_lookup" (is this file, text or page on the record). Nothing about the person checking is kept, only the owner of
 * the record and, when one was sent, the API key id.
 *
 * Totals since start feed /metrics. Today's and yesterday's counts by owner
 * and by key are served to the operator's billing service from
 * GET /metrics/lookups, and saved to <dataDir>/lookup-meter.json every few
 * minutes so a restart keeps the day.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const fs = require("fs");
const path = require("path");
const { nowMs, toIso } = require("../../../shared/time");

const TYPES = Object.freeze(["tipid", "ctid", "similar", "history", "content_lookup"]);
const OTHER = "other";
const TIP_ID_RE = /^tip:\/\/id\/[A-Za-z0-9-]{1,64}$/;
const KEY_ID_RE = /^[A-Za-z0-9_-]{1,64}$/;

function _day(ms) {
  return toIso(ms).slice(0, 10);   // UTC calendar day, YYYY-MM-DD
}

function _emptyDay(day) {
  const d = { day, totals: {}, by_issuer: {}, by_key: {} };
  for (const t of TYPES) { d.totals[t] = 0; d.by_issuer[t] = new Map(); d.by_key[t] = new Map(); }
  return d;
}

function _toJson(d) {
  if (!d) return null;
  const out = { day: d.day, totals: { ...d.totals }, by_issuer: {}, by_key: {} };
  for (const t of TYPES) {
    out.by_issuer[t] = Object.fromEntries(d.by_issuer[t]);
    out.by_key[t] = Object.fromEntries(d.by_key[t]);
  }
  return out;
}

function _fromJson(j) {
  if (!j || typeof j.day !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(j.day)) return null;
  const d = _emptyDay(j.day);
  for (const t of TYPES) {
    const n = Number(j.totals && j.totals[t]);
    d.totals[t] = Number.isSafeInteger(n) && n >= 0 ? n : 0;
    for (const [src, dst] of [[j.by_issuer && j.by_issuer[t], d.by_issuer[t]], [j.by_key && j.by_key[t], d.by_key[t]]]) {
      if (!src || typeof src !== "object") continue;
      for (const [k, v] of Object.entries(src)) {
        const c = Number(v);
        if (typeof k === "string" && k.length <= 80 && Number.isSafeInteger(c) && c > 0) dst.set(k, c);
      }
    }
  }
  return d;
}

/**
 * @param {object} [opts]
 * @param {string} [opts.dataDir]     where lookup-meter.json lives; no file when absent
 * @param {number} [opts.flushMs]     how often the day is saved (default 5 min)
 * @param {number} [opts.maxPerType]  distinct owners or keys kept per type and day;
 *                                    beyond it they count under "other" (default 50,000)
 * @param {Function} [opts.now]       clock, for tests
 * @param {object} [opts.log]
 */
function createLookupMeter({ dataDir, flushMs = 5 * 60 * 1000, maxPerType = 50000, now = nowMs, log } = {}) {
  const file = dataDir ? path.join(dataDir, "lookup-meter.json") : null;
  let current = _emptyDay(_day(now()));
  let previous = null;
  const sinceStart = Object.fromEntries(TYPES.map(t => [t, 0]));
  let timer = null;
  let lastSaveError = null;   // warn once per distinct failure, not every flush

  // Restore today's and yesterday's counts after a restart.
  if (file) {
    try {
      const saved = JSON.parse(fs.readFileSync(file, "utf8"));
      const cur = _fromJson(saved && saved.current);
      const prev = _fromJson(saved && saved.previous);
      if (cur && cur.day === current.day) { current = cur; previous = prev; }
      else if (cur && cur.day < current.day) { previous = cur; }
    } catch (e) {
      if (e && e.code !== "ENOENT" && log) log.warn(`lookup meter: could not read ${file}: ${e.message}`);
    }
  }

  function _roll() {
    const today = _day(now());
    if (today !== current.day) { previous = current; current = _emptyDay(today); }
  }

  function _bump(map, key) {
    if (map.has(key)) map.set(key, map.get(key) + 1);
    else if (map.size < maxPerType) map.set(key, 1);
    else map.set(OTHER, (map.get(OTHER) || 0) + 1);
  }

  /** Count one lookup. issuer: the record owner's TIP-ID; keyId: the API key id. */
  function record(type, { issuer, keyId } = {}) {
    if (!TYPES.includes(type)) return;
    _roll();
    current.totals[type] += 1;
    sinceStart[type] += 1;
    if (typeof issuer === "string" && TIP_ID_RE.test(issuer)) _bump(current.by_issuer[type], issuer);
    if (typeof keyId === "string" && KEY_ID_RE.test(keyId)) _bump(current.by_key[type], keyId);
  }

  function snapshot() {
    _roll();
    return { current: _toJson(current), previous: _toJson(previous) };
  }

  function totalsSinceStart() { return { ...sinceStart }; }

  function flush() {
    if (!file) return false;
    try {
      fs.mkdirSync(path.dirname(file), { recursive: true });
      const tmp = `${file}.tmp`;
      fs.writeFileSync(tmp, JSON.stringify(snapshot()));
      fs.renameSync(tmp, file);
      if (lastSaveError && log) log.info(`lookup meter: saving to ${file} again`);
      lastSaveError = null;
      return true;
    } catch (e) {
      const code = (e && e.code) || "error";
      if (code !== lastSaveError && log) {
        const hint = code === "EACCES" || code === "EPERM"
          ? " (the data folder must be writable by the node's user; counts are kept in memory until it is)"
          : "";
        log.warn(`lookup meter: could not save ${file}: ${e.message}${hint}`);
      }
      lastSaveError = code;
      return false;
    }
  }

  function start() {
    if (timer || !file) return;
    timer = setInterval(flush, flushMs);
    if (typeof timer.unref === "function") timer.unref();
  }

  function stop() {
    if (timer) { clearInterval(timer); timer = null; }
    flush();
  }

  return { record, snapshot, totalsSinceStart, flush, start, stop, TYPES };
}

module.exports = { createLookupMeter, LOOKUP_TYPES: TYPES };
