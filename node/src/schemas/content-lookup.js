"use strict";

// POST /v1/content/lookup request schema: "is this content on the record?"
//
// The caller computes everything on its own device (the file never reaches the
// node) and sends, per item, the file's exact SHAKE-256 and/or the
// tip-content-fingerprint output. Every field is bounded here so one lookup
// costs the same whatever it carries; the matchers then read capped candidate
// sets (see LOOKUP below).

const { schemaError } = require("./_common");
const { validateDocumentItem, isMinhash } = require("./content-register");
const { PERCEPTUAL_FINGERPRINT_KIND_VALUES } = require("../../../shared/constants");

const LOOKUP = Object.freeze({
  MAX_ITEMS: 8,
  MAX_LIMIT: 10,
  DEFAULT_LIMIT: 10,
  MAX_PROFILE_LEN: 40,
  MAX_VIDEO_FEATURES: 10000,
  MAX_AUDIO_LANDMARKS: 200000,
  // Audio is matched on one window of the query (time-offset histograms find an
  // excerpt anywhere in a registered track, so a window is enough to identify it).
  AUDIO_WINDOW_FRAMES: 1940,   // about 90 s at hop 512 / 11025 Hz
  // Candidate rows read per query, whatever the index size.
  MAX_ROWS: Object.freeze({ text: 500, image: 2000, video: 4000, audio: 20000 }),
});

const HEX64 = /^[0-9a-f]{64}$/;

function _bad(i, what, code = "lookup_item_invalid") {
  return schemaError(400, `items[${i}]: ${what}`, code);
}

function _int(v, min, max) {
  return Number.isSafeInteger(v) && v >= min && v <= max;
}

function _profile(p, i) {
  if (typeof p.profile !== "string" || !p.profile || p.profile.length > LOOKUP.MAX_PROFILE_LEN) {
    throw _bad(i, "perceptual.profile must be a short non-empty string");
  }
}

function _validatePerceptual(p, i) {
  if (!p || typeof p !== "object" || Array.isArray(p)) throw _bad(i, "perceptual must be an object");
  if (!PERCEPTUAL_FINGERPRINT_KIND_VALUES.has(p.kind)) throw _bad(i, "perceptual.kind must be text, image, video, audio or document");
  if (p.tier === "reject") return null; // nothing to match; the exact hash may still answer
  if (p.kind === "document") {
    validateDocumentItem(p, i);
    return p;
  }
  _profile(p, i);
  if (p.kind === "text") {
    if (p.tier === "char" && isMinhash(p.minhash)) return { kind: "text", profile: p.profile, tier: "char", minhash: p.minhash };
    if (p.tier === "micro") return null; // short text matches by its exact hash only
    throw _bad(i, "text fingerprint must be tier char with a 128-value minhash, or tier micro");
  }
  if (p.kind === "image") {
    if (typeof p.pdq !== "string" || !HEX64.test(p.pdq)) throw _bad(i, "image pdq must be 64 lowercase hex characters");
    // Required: the match quality floor is enforced on it, and a code with no
    // quality would skip the floor and reach the flat-picture keys.
    if (!_int(p.quality, 0, 100)) throw _bad(i, "image quality must be an integer 0 to 100");
    return { kind: "image", profile: p.profile, pdq: p.pdq, quality: p.quality };
  }
  if (p.kind === "video") {
    const f = p.features;
    if (!Array.isArray(f) || f.length === 0 || f.length > LOOKUP.MAX_VIDEO_FEATURES) {
      throw _bad(i, `video features must be 1 to ${LOOKUP.MAX_VIDEO_FEATURES} frames`);
    }
    const features = new Array(f.length);
    for (let k = 0; k < f.length; k++) {
      const x = f[k];
      if (!x || typeof x.pdq !== "string" || !HEX64.test(x.pdq) || !_int(x.quality, 0, 100)
        || !_int(x.frame, 0, 1e9) || !(typeof x.timestamp === "number" && Number.isFinite(x.timestamp) && x.timestamp >= 0)) {
        throw _bad(i, "each video frame must be { frame, timestamp, pdq, quality } within bounds");
      }
      features[k] = { frame: x.frame, timestamp: x.timestamp, pdq: x.pdq, quality: x.quality };
    }
    return { kind: "video", profile: p.profile, features };
  }
  // audio
  const l = p.landmarks;
  if (!Array.isArray(l) || l.length === 0 || l.length > LOOKUP.MAX_AUDIO_LANDMARKS) {
    throw _bad(i, `audio landmarks must be 1 to ${LOOKUP.MAX_AUDIO_LANDMARKS}`);
  }
  for (const x of l) {
    if (!x || !_int(x.hash, 0, 0xffffff) || !_int(x.t, 0, 1e8)) throw _bad(i, "each audio landmark must be { hash, t } within bounds");
  }
  // The densest window of the query (a two-pointer pass over the times):
  // a whole track and a clip are both identified from it, and a silent
  // stretch never becomes the only part that is checked.
  const sorted = l.map((x) => ({ hash: x.hash, t: x.t })).sort((a, b) => a.t - b.t);
  let bestLo = 0; let bestCount = 0;
  for (let a = 0, b = 0; a < sorted.length; a++) {
    while (b < sorted.length && sorted[b].t < sorted[a].t + LOOKUP.AUDIO_WINDOW_FRAMES) b++;
    if (b - a > bestCount) { bestCount = b - a; bestLo = a; }
  }
  const landmarks = sorted.slice(bestLo, bestLo + bestCount);
  return { kind: "audio", profile: p.profile, landmarks };
}

/** Validates and normalizes a lookup body. Returns { items, limit }, where each
 *  item is { exact: hex|null, perceptual: object|null } carrying only the
 *  fields the matchers read. Throws a 400 schemaError on anything else. */
function parseLookupRequest(body) {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    throw schemaError(400, "body must be an object with items", "lookup_invalid");
  }
  const raw = body.items;
  if (!Array.isArray(raw) || raw.length === 0 || raw.length > LOOKUP.MAX_ITEMS) {
    throw schemaError(400, `items must be an array of 1 to ${LOOKUP.MAX_ITEMS}`, "lookup_items_invalid");
  }
  let limit = LOOKUP.DEFAULT_LIMIT;
  if (body.limit !== undefined) {
    if (!_int(body.limit, 1, LOOKUP.MAX_LIMIT)) throw schemaError(400, `limit must be 1 to ${LOOKUP.MAX_LIMIT}`, "lookup_limit_invalid");
    limit = body.limit;
  }
  const items = raw.map((it, i) => {
    if (!it || typeof it !== "object" || Array.isArray(it)) throw _bad(i, "must be an object");
    let exact = null;
    if (it.exact !== undefined && it.exact !== null) {
      if (typeof it.exact !== "string" || !HEX64.test(it.exact)) throw _bad(i, "exact must be 64 lowercase hex characters");
      exact = it.exact;
    }
    const perceptual = it.perceptual !== undefined && it.perceptual !== null ? _validatePerceptual(it.perceptual, i) : null;
    if (!exact && it.perceptual == null) throw _bad(i, "needs exact, perceptual or both");
    return { exact, perceptual };
  });
  return { items, limit };
}

module.exports = { parseLookupRequest, LOOKUP };
