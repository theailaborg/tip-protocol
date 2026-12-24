"use strict";

// Text as a database can hold it. Postgres refuses U+0000 and no driver can store half of
// a surrogate pair, while a JavaScript string can hold both.
//
// © 2026 The AI Lab Intelligence Unobscured, Inc.
// License: TIPCL-1.0

const { StringDecoder } = require("string_decoder");

const UNSTORABLE = /\u0000|\p{Surrogate}/u;   // with the u flag, only a half pair is a Surrogate

function isPlain(s) {
  return !UNSTORABLE.test(s);
}

// For node-local notes, which are read by people: always storable, never more than max bytes.
function noteText(v, max) {
  if (v == null) return null;
  const s = typeof v === "string" ? v : String(JSON.stringify(v));
  const bytes = Buffer.from(s.slice(0, max));   // half a pair becomes U+FFFD here
  return new StringDecoder("utf8").write(bytes.subarray(0, max)).replaceAll("\0", "?");
}

// SQLite keeps no exact copy of half a surrogate pair. Such a string is written as `mark`
// plus its JSON and read back from it. The mark is random for each database file, so no
// stored value can be taken for one by accident or on purpose.
function markStatement(st, mark) {
  const enc = (v) => (typeof v === "string" && !isPlain(v) ? mark + JSON.stringify(v) : v);
  const dec = (v) => (typeof v === "string" && v.startsWith(mark) ? JSON.parse(v.slice(mark.length)) : v);
  const args = (list) => list.map((a) => (a && typeof a === "object" && !Array.isArray(a) && !Buffer.isBuffer(a) ? mapValues(a, enc)
    : Array.isArray(a) ? a.map(enc) : enc(a)));
  const row = (r) => (r && typeof r === "object" && !Buffer.isBuffer(r) ? mapValues(r, dec) : dec(r));
  return {
    run: (...a) => st.run(...args(a)),
    get: (...a) => row(st.get(...args(a))),
    all: (...a) => st.all(...args(a)).map(row),
    *iterate(...a) { for (const r of st.iterate(...args(a))) yield row(r); },
    pluck(...on) { st.pluck(...on); return this; },
  };
}

// The same object when nothing changes.
function mapValues(obj, fn) {
  let out = obj;
  for (const k of Object.keys(obj)) {
    const v = fn(obj[k]);
    if (v !== obj[k]) { if (out === obj) out = { ...obj }; out[k] = v; }
  }
  return out;
}

module.exports = { isPlain, noteText, markStatement };
