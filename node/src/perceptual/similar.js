"use strict";

// Perceptual "similar content" orchestration. Given a ctid already in the
// off-DAG index, use ITS OWN stored fingerprints (one per component) as queries
// against the index, then aggregate the hits across every component/modality by
// ctid, keeping each candidate's best normalised score. Returns the top-N
// candidate ctids with a 0-1 score + the raw per-modality metric, for the
// caller (content-service) to enrich into UI cards.
//
// Single-node for now: only matches content this node has ingested. Cross-node
// coverage arrives with off-DAG perceptual_fingerprint replication (GH issue).

const { matchText, matchImage, matchVideo, matchAudio, IMAGE_DISTANCE } = require("./matcher");
const { matchDocument } = require("./document-index");

// Map each modality's native metric onto a common 0-1 "more similar = higher"
// scale so candidates from different modalities can be ranked together.
function _normScore(modality, hit) {
  if (modality === "text") return hit.similarity;                                   // 0-1 (Jaccard)
  // Divide by IMAGE_DISTANCE+1, not IMAGE_DISTANCE: a match at the inclusive floor
  // (distance === IMAGE_DISTANCE) is still a real near-dup, so it must score > 0
  // instead of collapsing to 0 and dropping out of the ranked top-N.
  if (modality === "image") return 1 - Math.min(hit.distance, IMAGE_DISTANCE) / (IMAGE_DISTANCE + 1); // Hamming -> (0,1]
  if (modality === "video") return hit.targetMatchPct / 100;                        // % -> 0-1
  if (modality === "audio") return Math.min(1, hit.scoreRatio);                     // ratio (already 0-1)
  if (modality === "document") return hit.score;                                    // documentScore (already 0-1)
  return 0;
}

// The raw per-modality metric, preserved so the UI can show the real figure
// (distance / similarity / coverage) alongside the normalised score.
function _rawMetric(modality, hit) {
  if (modality === "text") return { similarity: hit.similarity };
  if (modality === "image") return { distance: hit.distance };
  if (modality === "video") return { target_match_pct: hit.targetMatchPct, query_match_pct: hit.queryMatchPct };
  // NB: key is `landmark_matches`, NOT `score` — a `score` key here would clobber
  // the card's normalised 0-1 `score` when the metric is spread into it.
  if (modality === "audio") return { landmark_matches: hit.score, score_ratio: hit.scoreRatio };
  if (modality === "document") {
    const c = hit.compare;
    return {
      shared_text: c.shared_text,
      same_wording: c.same_wording,
      cross_format: c.cross_format,
      text_similarity: c.text_similarity,
      images: c.images,
      textless_pages: c.textless_pages,
      units: c.units && { a: c.units.a, b: c.units.b, shared: c.units.shared, reordered: c.units.reordered },
    };
  }
  return {};
}

// A hit carries its own `modality` when it differs from the query's: a document
// also finds posts by its text and images posted alone by its pictures.
async function _matchFor(dag, modality, fp, ctid, owner, bounds) {
  // bounds: { maxRows, stats } from a public lookup; absent on register and similar.
  const opts = { excludeCtid: ctid, ...(bounds || {}) };
  if (modality === "text") return matchText(dag, fp, opts);
  if (modality === "image") return matchImage(dag, fp, opts);
  if (modality === "video") return matchVideo(dag, fp, opts);
  if (modality === "audio") return matchAudio(dag, fp, opts);
  if (modality === "document") {
    const docs = await matchDocument(dag, fp, { excludeCtid: ctid, owner, ...(bounds || {}) });
    const texts = fp.text ? await matchText(dag, fp.text, { ...opts, documents: false }) : [];
    return [...docs, ...texts.map((h) => ({ ...h, modality: "text" }))];
  }
  return [];
}

async function findSimilarCtids(dag, ctid, opts = {}) {
  // Advisory + optional: a store without the perceptual index (some test
  // doubles, future minimal backends) simply has no similar content.
  if (typeof dag.getPerceptualFingerprint !== "function") return [];
  const limit = opts.limit != null ? opts.limit : 5;
  const best = new Map(); // candidate ctid -> { score, modality, component_idx, metric }
  const rec = dag.getContent(ctid);
  const owner = rec ? rec.author_tip_id : null;

  // Walk the source content's components (contiguous from 0) and query each.
  for (let i = 0; ; i++) {
    const row = await dag.getPerceptualFingerprint(ctid, i);
    if (!row) break;
    let fp;
    try {
      fp = JSON.parse(row.fingerprint);
    } catch {
      continue;
    }
    const hits = await _matchFor(dag, row.modality, fp, ctid, owner);
    for (const hit of hits) {
      const modality = hit.modality || row.modality;
      const score = _normScore(modality, hit);
      const prev = best.get(hit.ctid);
      if (!prev || score > prev.score) {
        best.set(hit.ctid, { score, modality, component_idx: i, metric: _rawMetric(modality, hit) });
      }
    }
  }

  return [...best.entries()]
    .map(([id, m]) => ({ ctid: id, ...m }))
    // Tie-break by ctid so the top-N is reproducible across backends (Map
    // insertion order differs between MemoryStore scan and SQLite/PG row order).
    .sort((a, b) => (b.score - a.score) || (a.ctid < b.ctid ? -1 : a.ctid > b.ctid ? 1 : 0))
    .slice(0, limit);
}

// Register-time variant of findSimilarCtids: matches the REQUEST's parsed
// fingerprint items (this content isn't indexed yet) instead of stored rows;
// same per-component match, best-hit-per-ctid aggregation, and ordering.
async function matchFingerprintItems(dag, items, opts = {}) {
  // Advisory + optional , same escape hatch as findSimilarCtids for stores
  // without the perceptual index (test doubles, minimal backends).
  if (typeof dag.getPerceptualFingerprint !== "function") return [];
  if (!Array.isArray(items) || items.length === 0) return [];
  const limit = opts.limit != null ? opts.limit : 5;
  const best = new Map(); // candidate ctid -> { score, modality, component_idx, metric }

  for (let i = 0; i < items.length; i++) {
    const fp = items[i] && items[i].perceptual;
    if (!fp || typeof fp.kind !== "string") continue;
    const hits = await _matchFor(dag, fp.kind, fp, opts.excludeCtid || null, opts.owner || null, opts.bounds);
    for (const hit of hits) {
      const modality = hit.modality || fp.kind;
      const score = _normScore(modality, hit);
      const prev = best.get(hit.ctid);
      if (!prev || score > prev.score) {
        best.set(hit.ctid, { score, modality, component_idx: i, metric: _rawMetric(modality, hit) });
      }
    }
  }

  return [...best.entries()]
    .map(([id, m]) => ({ ctid: id, ...m }))
    // Same reproducible ordering contract as findSimilarCtids.
    .sort((a, b) => (b.score - a.score) || (a.ctid < b.ctid ? -1 : a.ctid > b.ctid ? 1 : 0))
    .slice(0, limit);
}

module.exports = { findSimilarCtids, matchFingerprintItems };
