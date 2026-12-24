"use strict";

// Text as a database can hold it. Postgres refuses U+0000 and no driver can store half of
// a surrogate pair, while a JavaScript string can hold both. toDb/fromDb change such a
// string (only such a string) to plain characters and back, so what is read after a
// restart is exactly what was in memory.
//
// © 2026 The AI Lab Intelligence Unobscured, Inc.
// License: TIPCL-1.0

const MARK = "\u0001json:";

const UNSTORABLE = /\u0000|\p{Surrogate}/u;   // with the u flag, only a half pair is a Surrogate

function isPlain(s) {
  return !UNSTORABLE.test(s);
}

function toDb(v) {
  if (typeof v !== "string" || (isPlain(v) && !v.startsWith(MARK))) return v;
  return MARK + JSON.stringify(v);
}

function fromDb(v) {
  if (typeof v !== "string" || !v.startsWith(MARK)) return v;
  try {
    const s = JSON.parse(v.slice(MARK.length));
    return typeof s === "string" ? s : v;
  } catch { return v; }
}

// A copy of the row with every text field storable. The same object when nothing changes.
function rowToDb(row) {
  let out = row;
  for (const k of Object.keys(row)) {
    const v = toDb(row[k]);
    if (v !== row[k]) { if (out === row) out = { ...row }; out[k] = v; }
  }
  return out;
}

// For node-local notes, which are read by people: always storable, never longer than max.
function noteText(v, max) {
  if (v == null) return null;
  const s = typeof v === "string" ? v : String(JSON.stringify(v));
  return s.slice(0, max).replace(/\u0000|\p{Surrogate}/gu, "\ufffd");
}

module.exports = { isPlain, toDb, fromDb, rowToDb, noteText };
