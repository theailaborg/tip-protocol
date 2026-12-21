"use strict";

// Perceptual matcher (query side): given a query fingerprint, find near-duplicate
// content already in the off-DAG index. Candidate-generation uses the package's
// pure key helpers (LSH bands) against minhash_band; each candidate is then
// verified with the package's pure Jaccard estimate. Returns an ADVISORY list of
// near-duplicate ctids (never a verdict).
//
// async on purpose so it works over both the sync stores (MemoryStore/SQLiteStore
// return values directly; await is a no-op) and the async KnexAdapter.
//
// Deep-imports only the dependency-free helpers so the node never pulls the
// compute-only deps (@noble / decoders). See my-notes/PERCEPTUAL_INDEX_PLAN.md.

const { lshBands } = require("tip-content-fingerprint/src/text/lsh");
const { jaccardEstimate } = require("tip-content-fingerprint/src/text/compare");
const { queryKeys } = require("tip-content-fingerprint/src/image/mih");
const { hammingHex } = require("tip-content-fingerprint/src/image/hamming");
const { performance } = require("perf_hooks");
const textIndex = require("./text-index");
const { queryKeys32, mergedQueryKeys32 } = require("./key32");

// Public lookups (opts.key32): each candidate query is cancelled after this
// long, so one slow query can never hold a database connection.
const LOOKUP_QUERY_TIMEOUT_MS = Math.max(100, Number(process.env.TIP_LOOKUP_QUERY_TIMEOUT_MS) || 1500);
const { log } = require("../logger");
const { VIDEO_MATCH_PROBE_FRAMES, VIDEO_MATCH_MAX_CANDIDATES, VIDEO_MATCH_SCORE_FRAMES, VIDEO_MATCH_YIELD_ROWS, TEXT_LSH, IMAGE_MATCH } = require("../../../shared/constants");

const TEXT_FLAG_THRESHOLD = 0.30; // reviewer-panel "possible copy" cutoff
const IMAGE_DISTANCE = 31;        // PDQ Hamming match floor (of 256)
const IMAGE_MIN_QUALITY = 49;     // discard flat/low-detail images
const VIDEO_DISTANCE = 31;        // per-frame PDQ Hamming "<" tolerance
const VIDEO_QUALITY = 50;         // frame quality filter F
const VIDEO_PC = 80;              // target-coverage % required for a match
const VIDEO_PQ = 0;               // query-coverage % (0 = clip-in-longer-video friendly)
const AUDIO_MIN_SCORE = 10;       // min time-consistent landmarks at the best offset
const AUDIO_MIN_RATIO = 0.06;     // min fraction of the smaller fingerprint

let _shadowInFlight = 0;

// opts.maxRows bounds a candidate query (public lookups pass it so one request
// costs the same at any index size). A query that comes back full is reported
// through opts.stats.truncated: the closest matches may lie past the cap.
// Public lookups (opts.key32) read the 32-bit key index once it is filled:
// bounded rows at any index size, complete recall up to Hamming 15.
function _useKey32(dag, opts) {
  return !!(opts && opts.key32 && typeof dag.findPhashKey32Candidates === "function"
    && typeof dag.phashKey32Ready === "function" && dag.phashKey32Ready());
}

function _capped(rows, opts) {
  if (opts && opts.maxRows && rows.length >= opts.maxRows && opts.stats) opts.stats.truncated = true;
  return rows;
}

// Find indexed texts that are near-duplicates of queryFp (char-tier MinHash only;
// micro-tier is exact-match, handled elsewhere). Returns [{ ctid, similarity }]
// sorted high-to-low, above the threshold. `documents: false` leaves out
// documents' own text (a document's text is matched to posts only); `skip(ctid)`
// drops a candidate before its fingerprints load.
async function matchText(dag, queryFp, opts) {
  opts = opts || {};
  const threshold = opts.threshold != null ? opts.threshold : TEXT_FLAG_THRESHOLD;
  if (!queryFp || queryFp.kind !== "text" || queryFp.tier !== "char" || !Array.isArray(queryFp.minhash)) {
    return [];
  }

  const scheme = textIndex.answerScheme();
  if (!textIndex.isReady(dag, scheme)) {
    textIndex.warnNotReady(dag, scheme);
    return [];
  }
  const filter = { excludeCtid: opts.excludeCtid, withDocuments: opts.documents !== false, skip: opts.skip || null,
    maxRows: opts.maxRows, stats: opts.stats };
  const answer = await _matchTextIn(dag, queryFp, scheme, threshold, filter);
  textIndex.recordLookup(scheme, "answer", answer);
  const shadow = textIndex.shadowScheme();
  if (!opts.maxRows && shadow && textIndex.isReady(dag, shadow) && _shadowInFlight < TEXT_LSH.SHADOW_MAX_IN_FLIGHT) {
    // Off the request path: the shadow scheme is timed and logged, never answered.
    // Under load only a sample is measured, so shadow work never queues up.
    _shadowInFlight++;
    setImmediate(() => {
      _matchTextIn(dag, queryFp, shadow, threshold, filter)
        .then((r) => {
          textIndex.recordLookup(shadow, "shadow", r);
          textIndex.logShadow(opts.excludeCtid, scheme, answer, shadow, r);
        })
        .catch((err) => log.warn(`text-lsh shadow lookup failed: ${err.message || err}`))
        .finally(() => { _shadowInFlight--; });
    });
  }
  return answer.matches;
}

// Every text component of a candidate is verified (a caption can follow an image),
// and a document's own text unless withDocuments is false; the best one counts.
async function _matchTextIn(dag, queryFp, scheme, threshold, { excludeCtid, withDocuments, skip, maxRows: rowCaps, stats }) {
  const t0 = performance.now();
  const bandHashes = lshBands(queryFp.minhash, { scheme });
  const maxRows = rowCaps ? rowCaps.text : undefined;
  const found = _capped(await dag.findMinhashCandidates(textIndex.bandProfile(queryFp.profile, scheme), bandHashes, maxRows,
    maxRows ? { timeoutMs: LOOKUP_QUERY_TIMEOUT_MS } : undefined),
    { maxRows, stats });
  const ctids = excludeCtid || skip ? found.filter((c) => c !== excludeCtid && !(skip && skip(c))) : found;
  const texts = ctids.length ? await dag.getTextFingerprintsByCtids(ctids) : [];
  const docs = withDocuments && ctids.length ? await dag.getDocumentTextsByCtids(ctids) : [];
  const best = new Map();
  for (const raw of [...texts.map((r) => [r.ctid, r.fingerprint]), ...docs.map((d) => [d.ctid, d.text])]) {
    let candFp;
    try {
      candFp = JSON.parse(raw[1]);
    } catch {
      continue;
    }
    if (!Array.isArray(candFp.minhash)) continue;
    const similarity = jaccardEstimate(queryFp.minhash, candFp.minhash);
    if (similarity >= threshold && similarity > (best.get(raw[0]) || 0)) best.set(raw[0], similarity);
  }
  const matches = [...best].map(([ctid, similarity]) => ({ ctid, similarity }));
  matches.sort((a, b) => (b.similarity - a.similarity) || (a.ctid < b.ctid ? -1 : a.ctid > b.ctid ? 1 : 0));
  return { matches, candidates: ctids.length, ms: performance.now() - t0 };
}

// A crowded chunk finds thousands of unrelated pictures (one stored for a flat background
// matches most others there) and is left out; null when every chunk is crowded.
async function _uncrowdedKeys(dag, profile, keys) {
  if (typeof dag.countPhashChunkRows !== "function") return keys;
  const counts = await dag.countPhashChunkRows(profile, "image", keys, IMAGE_MATCH.MAX_CHUNK_ROWS);
  const kept = keys.map((k, i) => (counts[i] > IMAGE_MATCH.MAX_CHUNK_ROWS ? [] : k));
  return kept.some((k) => k.length) ? kept : null;
}

// Find indexed images that are near-duplicates of queryFp. MIH candidate-gen on
// phash_code, then full-Hamming verify (<= distanceThreshold), quality-gated.
// Returns [{ ctid, distance }] sorted closest-first.
async function matchImage(dag, queryFp, opts) {
  opts = opts || {};
  // The same match threshold on every path. Through phash_key32 every copy
  // within KEY32_RECALL_DISTANCE is a candidate for certain and copies further
  // out usually are (19 of 20 at 20 bits on a million pictures); a node still
  // filling phash_key32 reads the 16-bit index, which finds all within 31.
  const maxDistance = opts.distanceThreshold != null ? opts.distanceThreshold : IMAGE_DISTANCE;
  const minQuality = opts.minQuality != null ? opts.minQuality : IMAGE_MIN_QUALITY;
  if (!queryFp || queryFp.kind !== "image" || typeof queryFp.pdq !== "string") return [];
  if (queryFp.quality != null && queryFp.quality < minQuality) return []; // unreliable query

  const maxRows = opts.maxRows ? opts.maxRows.image : undefined;
  const bounded = opts.key32 ? { minQuality, timeoutMs: LOOKUP_QUERY_TIMEOUT_MS } : undefined;
  let candidates;
  if (_useKey32(dag, opts)) {
    candidates = _capped(await dag.findPhashKey32Candidates(queryFp.profile, "image", queryKeys32(queryFp.pdq), maxRows, bounded),
      { maxRows, stats: opts.stats });
  } else {
    const keys = await _uncrowdedKeys(dag, queryFp.profile, queryKeys(queryFp.pdq));
    if (!keys) return [];
    candidates = _capped(await dag.findPhashCandidates(queryFp.profile, "image", keys, maxRows, bounded),
      { maxRows, stats: opts.stats });
  }

  const best = new Map(); // ctid -> smallest distance seen
  for (const c of candidates) {
    if (opts.excludeCtid && c.ctid === opts.excludeCtid) continue;
    if (opts.skip && opts.skip(c.ctid)) continue;
    if (c.quality != null && c.quality < minQuality) continue;
    const distance = hammingHex(queryFp.pdq, c.pdq);
    if (distance <= maxDistance) {
      const prev = best.get(c.ctid);
      if (prev == null || distance < prev) best.set(c.ctid, distance);
    }
  }
  return [...best.entries()]
    .map(([ctid, distance]) => ({ ctid, distance }))
    .sort((a, b) => a.distance - b.distance);
}

// Bidirectional frame-set overlap, mirroring the package's compareVideo
// (matchTwoHashBrute): coverage = number of A-frames with ANY B-frame within
// Hamming < D. Reimplemented here (not imported) because the package's video
// module pulls the wasm decode stack at load; only the pure hammingHex is used.
// hammingHex re-parses hex on every call (~4 us); scoring compares frame sets
// pairwise, so decode each set to bytes once and popcount (~0.05 us/pair).
const _POPCOUNT = new Uint8Array(256);
for (let i = 0; i < 256; i++) _POPCOUNT[i] = _POPCOUNT[i >> 1] + (i & 1);

function _decodePdqSet(frames) {
  return frames.map((f) => Buffer.from(f.pdq, "hex"));
}

function _hammingBytes(a, b) {
  let d = 0;
  for (let i = 0; i < a.length; i++) d += _POPCOUNT[a[i] ^ b[i]];
  return d;
}

const _yield = () => new Promise((resolve) => setImmediate(resolve));

async function _coverage(A, B, D) {
  let n = 0;
  let sinceYield = 0;
  for (const a of A) {
    for (const b of B) {
      if (_hammingBytes(a, b) < D) { n++; break; }
    }
    if (++sinceYield >= VIDEO_MATCH_YIELD_ROWS) {
      sinceYield = 0;
      await _yield();
    }
  }
  return n;
}

// Evenly spaced subset: probing every Nth frame finds any candidate that
// shares more than a sliver of content, at a bounded candidate-gen cost.
function evenSample(arr, n) {
  if (arr.length <= n) return arr;
  if (n <= 1) return arr.slice(0, n);
  const out = [];
  for (let i = 0; i < n; i++) out.push(arr[Math.floor((i * (arr.length - 1)) / (n - 1))]);
  return out;
}

// One MIH candidate query for several PDQ hashes: the union of their keys per chunk.
function mergedProbeKeys(pdqs) {
  const merged = Array.from({ length: 16 }, () => new Set());
  for (const pdq of pdqs) {
    const keys = queryKeys(pdq);
    for (let i = 0; i < 16; i++) for (const k of keys[i]) merged[i].add(k);
  }
  return merged.map((s) => [...s]);
}

// Find indexed videos that are near-duplicates of queryFp. Per query frame: MIH
// candidate-gen on phash_code (modality 'video') -> candidate ctids; then fetch
// each candidate's full frame set and score the bidirectional overlap. Returns
// [{ ctid, queryMatchPct, targetMatchPct }] for matches (target coverage >= Pc).
async function matchVideo(dag, queryFp, opts) {
  opts = opts || {};
  // Per-frame "<" tolerance, the same on every path: a heavy re-encode decoded
  // in a browser sits 10 to 24 bits from the original's frames.
  const D = opts.distanceTolerance != null ? opts.distanceTolerance : VIDEO_DISTANCE;
  const F = opts.qualityTolerance != null ? opts.qualityTolerance : VIDEO_QUALITY;
  const Pc = opts.pc != null ? opts.pc : VIDEO_PC;
  const Pq = opts.pq != null ? opts.pq : VIDEO_PQ;
  if (!queryFp || queryFp.kind !== "video" || !Array.isArray(queryFp.features)) return [];

  const q = queryFp.features.filter((f) => typeof f.pdq === "string" && (f.quality == null || f.quality >= F));
  if (!q.length) return [];

  // Candidate-gen probes a bounded, evenly spaced frame subset in ONE store
  // call (per-chunk key union across probes).
  const key32 = _useKey32(dag, opts);
  // A public lookup probes 32 frames (264 keys each): one probe within 15 bits
  // makes the video a candidate, and the coverage score below still compares
  // every frame of each candidate at the full tolerance.
  const probeFrames = opts.probeFrames != null ? opts.probeFrames : (key32 ? 32 : VIDEO_MATCH_PROBE_FRAMES);
  const probes = evenSample(q, probeFrames);
  const maxRows = opts.maxRows ? opts.maxRows.video : undefined;
  const bounded = opts.key32 ? { minQuality: F, timeoutMs: LOOKUP_QUERY_TIMEOUT_MS } : undefined;
  const candidates = _capped(key32
    ? await dag.findPhashKey32Candidates(queryFp.profile, "video", mergedQueryKeys32(probes.map((f) => f.pdq)), maxRows, bounded)
    : await dag.findPhashCandidates(queryFp.profile, "video", mergedProbeKeys(probes.map((f) => f.pdq)), maxRows, bounded),
  { maxRows, stats: opts.stats });

  // A chunk hit is only a candidate (a random frame collides with a probe's
  // 16x17 keys ~0.4% of the time), so raw hit counts grow with video length.
  // Rank by probes verified at full Hamming distance instead.
  const probeBytes = _decodePdqSet(probes);
  const hitsByCtid = new Map(); // ctid -> Set(verified probe index)
  let sinceYield = 0;
  for (const c of candidates) {
    if (opts.excludeCtid && c.ctid === opts.excludeCtid) continue;
    if (opts.skip && opts.skip(c.ctid)) continue;
    if (c.quality != null && c.quality < F) continue;
    let hits = hitsByCtid.get(c.ctid);
    if (hits && hits.size === probeBytes.length) continue;
    const pdq = Buffer.from(c.pdq, "hex");
    for (let i = 0; i < probeBytes.length; i++) {
      if (hits && hits.has(i)) continue;
      if (_hammingBytes(probeBytes[i], pdq) < D) {
        if (!hits) hitsByCtid.set(c.ctid, (hits = new Set()));
        hits.add(i);
      }
    }
    if (++sinceYield >= VIDEO_MATCH_YIELD_ROWS) {
      sinceYield = 0;
      await _yield();
    }
  }
  const maxCandidates = opts.maxCandidates != null ? opts.maxCandidates : VIDEO_MATCH_MAX_CANDIDATES;
  const ctids = [...hitsByCtid.entries()]
    .sort((a, b) => (b[1].size - a[1].size) || (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
    .slice(0, maxCandidates)
    .map(([ctid]) => ctid);

  // Scoring samples both frame sets: coverage over an evenly spaced subset is
  // an unbiased estimate of the full-set percentage at a bounded cost, given
  // both sides are in frame order (features, and the store's ctid rows).
  const scoreFrames = opts.scoreFrames != null ? opts.scoreFrames : VIDEO_MATCH_SCORE_FRAMES;
  const qs = _decodePdqSet(evenSample(q, scoreFrames));
  const out = [];
  for (const ctid of ctids) {
    const rows = await dag.getPhashCodesByCtid(ctid);
    const t = rows.filter((r) => r.modality === "video" && (r.quality == null || r.quality >= F));
    if (!t.length) continue;
    const ts = _decodePdqSet(evenSample(t, scoreFrames));
    const queryMatchPct = ((await _coverage(qs, ts, D)) * 100) / qs.length;
    const targetMatchPct = ((await _coverage(ts, qs, D)) * 100) / ts.length;
    if (queryMatchPct >= Pq && targetMatchPct >= Pc) out.push({ ctid, queryMatchPct, targetMatchPct });
  }
  out.sort((a, b) => b.targetMatchPct - a.targetMatchPct);
  return out;
}

// Find indexed audio clips that are near-duplicates of queryFp. Shazam-style
// time-offset histogram (Wang 2003), the same decision the package's compareAudio
// makes, but driven off the inverted landmark index instead of a full pairwise
// scan: candidate-gen pulls only the indexed landmarks whose hash the query also
// carries, then per candidate clip the shared (query->target) time shifts are
// histogrammed; the tallest bin is the count of time-consistent landmarks (the
// score) and its offset is where the query aligns inside the clip. scoreRatio
// normalises by the smaller fingerprint (the clip's FULL landmark_count, kept on
// audio_clip even when only a subset is indexed). Returns [{ ctid, score,
// scoreRatio, offset }] sorted highest-score-first, offset in frame units.
async function matchAudio(dag, queryFp, opts) {
  opts = opts || {};
  const minScore = opts.minScore != null ? opts.minScore : AUDIO_MIN_SCORE;
  const minRatio = opts.minRatio != null ? opts.minRatio : AUDIO_MIN_RATIO;
  if (!queryFp || queryFp.kind !== "audio" || !Array.isArray(queryFp.landmarks)) return [];

  const queryByHash = new Map(); // hash -> [query times]
  for (const lm of queryFp.landmarks) {
    let arr = queryByHash.get(lm.hash);
    if (!arr) queryByHash.set(lm.hash, (arr = []));
    arr.push(lm.t);
  }
  const qCount = queryFp.landmarks.length;
  if (!qCount) return [];

  const maxRows = opts.maxRows ? opts.maxRows.audio : undefined;
  const candidates = _capped(await dag.findAudioCandidates(queryFp.profile, [...queryByHash.keys()], maxRows,
    maxRows ? { timeoutMs: LOOKUP_QUERY_TIMEOUT_MS } : undefined),
    { maxRows, stats: opts.stats });

  // Per clip: offset histogram + running best bin (offset = target_t - query_t).
  const perClip = new Map(); // clip_id -> { hist: Map, bestOff, bestCount }
  for (const row of candidates) {
    const qts = queryByHash.get(row.hash);
    if (!qts) continue;
    let agg = perClip.get(row.clip_id);
    if (!agg) perClip.set(row.clip_id, (agg = { hist: new Map(), bestOff: 0, bestCount: 0 }));
    for (let i = 0; i < qts.length; i++) {
      const off = row.t - qts[i];
      const c = (agg.hist.get(off) || 0) + 1;
      agg.hist.set(off, c);
      if (c > agg.bestCount) { agg.bestCount = c; agg.bestOff = off; }
    }
  }

  const byCtid = new Map(); // ctid -> best { score, scoreRatio, offset }
  for (const [clipId, agg] of perClip) {
    const clip = await dag.getAudioClip(clipId);
    if (!clip) continue;
    if (opts.excludeCtid && clip.ctid === opts.excludeCtid) continue;
    if (opts.skip && opts.skip(clip.ctid)) continue;
    const denom = Math.max(1, Math.min(qCount, clip.landmark_count));
    const scoreRatio = agg.bestCount / denom;
    if (agg.bestCount < minScore || scoreRatio < minRatio) continue;
    const hit = { ctid: clip.ctid, score: agg.bestCount, scoreRatio, offset: agg.bestOff };
    const prev = byCtid.get(clip.ctid);
    if (!prev || hit.score > prev.score) byCtid.set(clip.ctid, hit);
  }
  return [...byCtid.values()].sort((a, b) => b.score - a.score);
}

module.exports = {
  matchText, matchImage, matchVideo, matchAudio, evenSample, mergedProbeKeys,
  TEXT_FLAG_THRESHOLD, IMAGE_DISTANCE, IMAGE_MIN_QUALITY, VIDEO_DISTANCE, VIDEO_QUALITY, VIDEO_PC, VIDEO_PQ,
  AUDIO_MIN_SCORE, AUDIO_MIN_RATIO,
};
