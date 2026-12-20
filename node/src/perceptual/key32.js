"use strict";

// 32-bit multi-index keys for PDQ (image and video frame) lookups at any scale.
//
// The 16-bit index (c0..c15, 16 x 17 keys) finds every match up to Hamming 31,
// but each 16-bit key is shared by about N/65536 stored codes, so one query reads
// about N/241 rows: 4,000 at a million images, 4 million at a billion. That is
// right for the register-time check on today's index, not for a public lookup.
//
// Here the 256-bit code is cut into 8 chunks of 32 bits. A query probes each
// chunk and its 32 one-bit neighbours (8 x 33 = 264 keys). By pigeonhole, two
// codes within Hamming 15 always share a chunk within one bit, so recall is
// complete up to 15 bits (re-encodes and resizes are usually 10 or fewer).
// Each key is shared by about N/2^32 codes: about 60 rows a query at a billion.
//
// A key carries its chunk position so one indexed column serves all 8 chunks:
// key = position * 2^32 + chunk value (below 2^35, exact in a JS number and a
// SQL bigint).

const CHUNKS = 8;
const TWO32 = 4294967296;
const HEX64 = /^[0-9a-f]{64}$/;

function _chunks(pdq) {
  if (typeof pdq !== "string" || !HEX64.test(pdq)) return null;
  const out = new Array(CHUNKS);
  for (let i = 0; i < CHUNKS; i++) out[i] = parseInt(pdq.slice(i * 8, i * 8 + 8), 16);
  return out;
}

/** The 8 keys stored for one code (empty for a malformed code). */
function storeKeys32(pdq) {
  const c = _chunks(pdq);
  if (!c) return [];
  return c.map((v, i) => i * TWO32 + v);
}

/** The 264 keys a query probes: each chunk and its one-bit neighbours. */
function queryKeys32(pdq) {
  const c = _chunks(pdq);
  if (!c) return [];
  const out = [];
  for (let i = 0; i < CHUNKS; i++) {
    const base = i * TWO32;
    out.push(base + c[i]);
    for (let b = 0; b < 32; b++) out.push(base + ((c[i] ^ (1 << b)) >>> 0));
  }
  return out;
}

/** Distinct query keys for several codes (video probe frames). */
function mergedQueryKeys32(pdqs) {
  const set = new Set();
  for (const p of pdqs) for (const k of queryKeys32(p)) set.add(k);
  return [...set];
}

// Codes below the match quality floor never match (the matchers drop them), and
// blank or flat frames below it all share the same keys: they are left out of
// this index so one key can never point at millions of rows.
const MIN_QUALITY = Object.freeze({ image: 49, video: 50 });

function usableForKey32(modality, quality) {
  const floor = MIN_QUALITY[modality];
  return floor != null && Number.isFinite(Number(quality)) && Number(quality) >= floor;
}

/** phash_key32 rows for phash_code rows ({ tip_ctid, component_idx, frame, profile, modality, quality, pdq }). */
function key32Rows(codes) {
  const out = [];
  for (const r of codes) {
    if (!usableForKey32(r.modality, r.quality)) continue;
    for (const key of storeKeys32(r.pdq)) {
      out.push({ profile: r.profile, modality: r.modality, key, tip_ctid: r.tip_ctid, component_idx: r.component_idx, frame: r.frame });
    }
  }
  return out;
}

module.exports = {
  storeKeys32, queryKeys32, mergedQueryKeys32, key32Rows, usableForKey32, MIN_QUALITY,
  // Complete recall up to this Hamming distance; further out a copy is usually,
  // not always, a candidate. The match threshold itself stays the matcher's.
  KEY32_RECALL_DISTANCE: 15,
};
