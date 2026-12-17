"use strict";
// Prefix index for TIP-ID search by name or by TIP-ID.
//
// A lookup costs O(log n) to find the first match plus the entries it reads, which are capped, so
// a search costs the same with a billion entries as with a thousand.
//
// Entries are "key\u0000handle" strings (a handle is a small number standing for one id), held in
// buckets by the key's first two characters. Each bucket has a large sorted run and a small sorted
// run of recent additions; a lookup reads both in order. The small run is folded into the large
// one only when it grows past a share of it, so steady registrations into a busy bucket ("jo",
// "ma") cost O(small run) each, not a rewrite of the bucket. Deletions are skipped on read and
// compacted away once they are a sixteenth of the bucket.
//
// The same class runs as one shard of a dedicated search service: a shard owns a set of buckets
// (by the hash of the bucket key), and the router sends a query to the one shard that owns its
// bucket. See docs/IDENTITY_SEARCH.md.

const MARKS = /\p{M}+/gu;
const NOT_WORD = /[^\p{L}\p{N}]+/gu;
const SEP = "\u0000";
const TOP = "￿";
const BUCKET_CHARS = 2;
const MAX_TOKENS = 8;
const SMALL_RUN_MIN = 1024;

// Lowercase, accents removed, punctuation to spaces: "José  O'Brien" -> "jose o brien".
function normalizeName(s) {
  return String(s ?? "").normalize("NFKD").replace(MARKS, "").toLowerCase().replace(NOT_WORD, " ").trim().replace(/\s+/g, " ");
}
// The words a name can be found by, each once, at most eight.
function nameTokens(s) {
  const n = normalizeName(s);
  return n ? [...new Set(n.split(" "))].slice(0, MAX_TOKENS) : [];
}
// Whole-name keys, so a common name is found by its full form: the name as written, the first and
// last word, and the last word first ("john smith", "smith john"). Typing either order, or the
// start of it, reaches the exact person directly instead of reading every Smith.
function nameKeys(s) {
  const w = nameTokens(s); if (!w.length) return [];
  const keys = [w.join(" ")];
  if (w.length >= 2) { const first = w[0], last = w[w.length - 1]; keys.push(first + " " + last, last + " " + first); }
  return [...new Set(keys)];
}
const bucketOf = (key) => Array.from(key).slice(0, BUCKET_CHARS).join("");

// Merge two sorted arrays, dropping duplicates. O(a + b).
function mergeSorted(a, b) {
  const out = new Array(a.length + b.length); let i = 0, j = 0, k = 0;
  while (i < a.length || j < b.length) {
    const v = j >= b.length || (i < a.length && a[i] <= b[j]) ? a[i++] : b[j++];
    if (k === 0 || out[k - 1] !== v) out[k++] = v;
  }
  out.length = k; return out;
}
function lowerBound(arr, x) {
  let lo = 0, hi = arr.length;
  while (lo < hi) { const mid = (lo + hi) >>> 1; if (arr[mid] < x) lo = mid + 1; else hi = mid; }
  return lo;
}
// Insert into a sorted array, keeping it sorted and without duplicates. O(n) for the small run only.
function insertSorted(arr, x) { const i = lowerBound(arr, x); if (arr[i] !== x) arr.splice(i, 0, x); }

class PrefixIndex {
  constructor() { this.buckets = new Map(); this.handleOf = new Map(); this.idOf = []; this.keysOf = new Map(); this.free = []; }
  get size() { return this.keysOf.size; }

  // Replace every key of one id. Keys shorter than two characters cannot be looked up, so they
  // are not kept.
  set(id, keys) {
    this.delete(id);
    const list = [...new Set(keys)].filter((k) => typeof k === "string" && Array.from(k).length >= BUCKET_CHARS && !k.includes(SEP));
    if (!list.length) return;
    let h = this.handleOf.get(id);
    if (h === undefined) { h = this.free.length ? this.free.pop() : this.idOf.length; this.handleOf.set(id, h); this.idOf[h] = id; }
    this.keysOf.set(h, list.join(SEP));
    const tag = SEP + h.toString(36);
    for (const k of list) {
      const b = this._bucket(bucketOf(k), true); const e = k + tag;
      if (b.dels.has(e)) b.dels.delete(e); else insertSorted(b.small, e);
      if (b.small.length > Math.max(SMALL_RUN_MIN, b.big.length >> 4)) { b.big = mergeSorted(b.big, b.small); b.small = []; }
    }
  }
  delete(id) {
    const h = this.handleOf.get(id); if (h === undefined) return;
    const joined = this.keysOf.get(h);
    if (joined !== undefined) {
      const tag = SEP + h.toString(36);
      for (const k of joined.split(SEP)) {
        const name = bucketOf(k), b = this._bucket(name, false); if (!b) continue; const e = k + tag;
        const i = lowerBound(b.small, e);
        if (b.small[i] === e) b.small.splice(i, 1); else b.dels.add(e);
        if (b.dels.size > Math.max(64, b.big.length >> 4)) this._compact(name, b);
      }
    }
    // A marked entry is skipped on read and dropped at compaction; if this handle is given to a
    // new id with the same key, set() unmarks it, which is then correct for the new id.
    this.keysOf.delete(h); this.handleOf.delete(id); this.idOf[h] = undefined; this.free.push(h);
  }
  clear() { this.buckets.clear(); this.handleOf.clear(); this.idOf = []; this.keysOf.clear(); this.free = []; }
  _bucket(name, make) {
    let b = this.buckets.get(name);
    if (!b && make) { b = { big: [], small: [], dels: new Set() }; this.buckets.set(name, b); }
    return b;
  }
  _compact(name, b) {
    const d = b.dels; b.big = b.big.filter((e) => !d.has(e)); b.dels = new Set();
    if (!b.big.length && !b.small.length) this.buckets.delete(name);
  }
  // About how many entries start with prefix (both runs, marked deletions included). O(log n).
  count(prefix) {
    if (Array.from(prefix).length < BUCKET_CHARS) return Infinity;
    const b = this._bucket(bucketOf(prefix), false); if (!b) return 0;
    const span = (arr) => lowerBound(arr, prefix + TOP) - lowerBound(arr, prefix);
    return span(b.big) + span(b.small);
  }
  // Ids whose key starts with prefix, in key order, at most `cap` read. Prefix of two or more
  // characters (shorter ones would read a whole alphabet).
  *prefix(prefix, cap = 1000) {
    if (Array.from(prefix).length < BUCKET_CHARS) return;
    const b = this._bucket(bucketOf(prefix), false); if (!b) return;
    let i = lowerBound(b.big, prefix), j = lowerBound(b.small, prefix), n = 0;
    while (n < cap) {
      const x = i < b.big.length && b.big[i].startsWith(prefix) ? b.big[i] : null;
      const y = j < b.small.length && b.small[j].startsWith(prefix) ? b.small[j] : null;
      if (x === null && y === null) return;
      let e; if (y === null || (x !== null && x <= y)) { e = x; i++; if (x === y) j++; } else { e = y; j++; }
      n++;
      if (b.dels.has(e)) continue;
      const cut = e.indexOf(SEP); const id = this.idOf[parseInt(e.slice(cut + 1), 36)];
      if (id !== undefined) yield { key: e.slice(0, cut), id };
    }
  }
}

module.exports = { PrefixIndex, normalizeName, nameTokens, nameKeys, bucketOf, mergeSorted, lowerBound, BUCKET_CHARS };
