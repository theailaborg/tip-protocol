"use strict";

const express = require("express");
const rateLimit = require("express-rate-limit");
const { isTrustedCaller, socketAddress, clientKey } = require("../middleware/trusted-caller");
const { asyncHandler } = require("../middleware/error-handler");
const { countLookup, contentOwner } = require("./_lookup-count");

// GET /content/:ctid?include=fingerprints[.modality,...]&video_every=N
// Fingerprints are opt-in so the default response (browser-extension
// contract) is byte-identical without the param.
// include=similar adds the similar-content cards; include=fingerprints[.modalities] the stored fingerprints.
// Comma-separated, in any order; a bare name after fingerprints.<m> is one more
// modality (fingerprints.text,image).
function _resolveOpts(q) {
  const opts = { includeSimilar: false };
  let modalities;   // undefined: no fingerprints, null: every modality
  for (const tok of String(q.include || "").split(",").map((s) => s.trim()).filter(Boolean)) {
    if (tok === "similar") opts.includeSimilar = true;
    else if (tok === "fingerprints") modalities = null;
    else if (tok.startsWith("fingerprints.")) {
      if (modalities !== null && tok.length > 13) modalities = [...(modalities || []), tok.slice(13)];
    } else if (Array.isArray(modalities)) modalities.push(tok);
  }
  if (modalities === undefined) return opts;
  return { ...opts, includeFingerprints: true, modalities, videoEvery: Math.max(1, Number(q.video_every) || 1) };
}

function createRouter({ contentService, lookupMeter = null, config = {} }) {
  const router = express.Router();
  const _trusted = (req) => isTrustedCaller(config.lookupTrustedCallers, req, config.lookupTrustedSecret);

  // "Is this content on the record?" costs more than a CTID read, so it has its
  // own limit on top of the global one: per IP, or per API key for a caller
  // such as the Verification Portal that answers for many visitors.
  const lookupLimiter = rateLimit({
    windowMs: 60 * 1000,
    max: (req) => {
      if (_trusted(req)) return config.lookupTrustedRateMax || 30000;
      return req.tipApiKey ? (req.tipApiKey.limit || config.apiKeyRateLimitMax || 6000) : (config.lookupRateLimitMax || 30);
    },
    keyGenerator: (req) => {
      if (_trusted(req)) return `lookup-trusted:${socketAddress(req)}`;
      return req.tipApiKey ? `lookup-key:${req.tipApiKey.id}` : `lookup:${clientKey(req.ip)}`;
    },
    standardHeaders: true, legacyHeaders: false,
    handler: (req, res) => {
      res.status(429).json({
        ok: false, status: 429,
        error: { message: "Too many content checks. Try again in a minute.", code: "RATE_LIMITED", request_id: req.id || null },
      });
    },
  });
  const ownerOf = (ctid) => (typeof contentService.ownerOf === "function" ? contentService.ownerOf(ctid) : null);

  router.post("/content/register", asyncHandler(async (req, res) => {
    const result = await contentService.register(req.body);
    res.status(202).json(result);
  }));

  // Explorer list — public, cursor-paginated. Filters: author, origin,
  // status, has_media. Slim rows; follow ctid for the full record.
  router.get("/content", asyncHandler(async (req, res) => {
    res.json(await contentService.listWithSitePage(req.query));
  }));

  // Many URLs' records at once (the VP's site batch); same rows as ?url= per URL.
  router.post("/content/by-urls", asyncHandler(async (req, res) => {
    res.json(await contentService.listByUrls(req.body));
  }));

  // Exact matches by normalized content hash, for the before-signing
  // "already registered" check. Separate path so /content/:ctid is untouched.
  router.get("/content-matches", asyncHandler((req, res) => {
    res.json(contentService.matchesByHash(String(req.query.hash || "")));
  }));

  // POST so the hashes and fingerprints stay out of URLs and access logs. The
  // body is parsed by the 2 MB lookup parser mounted ahead of the global one.
  // Read-only: nothing is stored. Never cached (answers change as records land).
  router.post("/content/lookup", lookupLimiter, asyncHandler(async (req, res) => {
    const result = await contentService.lookup(req.body, { trusted: _trusted(req) });
    countLookup(lookupMeter, "content_lookup", req, null);
    res.set("Cache-Control", "no-store");
    res.json(result);
  }));

  router.get("/content/:ctid", asyncHandler(async (req, res) => {
    const opts = _resolveOpts(req.query);
    let rec;
    try {
      rec = await contentService.resolve(req.params.ctid, opts);
    } catch (e) {
      countLookup(lookupMeter, "ctid", req, null);
      throw e;
    }
    const owner = contentOwner(rec);
    countLookup(lookupMeter, "ctid", req, owner);
    if (opts.includeSimilar) countLookup(lookupMeter, "similar", req, owner);
    res.json(rec);
  }));

  // OG card read — slim, crawler-cacheable projection used by the Open
  // Graph edge functions. Separate path from /content/:ctid so the
  // browser-extension contract is never affected.
  router.get("/content/:ctid/og", asyncHandler((req, res) => {
    res.set("Cache-Control", "public, max-age=300, stale-while-revalidate=600");
    res.json(contentService.resolveForOg(req.params.ctid));
  }));

  // Perceptually-similar content for this ctid: top-N near-duplicates by score,
  // each as a small content card for the FE. Advisory, off-DAG. ?limit (default
  // 5, max 20).
  router.get("/content/:ctid/similar", asyncHandler(async (req, res) => {
    let result;
    try {
      result = await contentService.findSimilar(req.params.ctid, { limit: req.query.limit });
    } catch (e) {
      countLookup(lookupMeter, "similar", req, null);
      throw e;
    }
    countLookup(lookupMeter, "similar", req, ownerOf(req.params.ctid));
    res.json(result);
  }));

  // Lightweight async-prescan poll endpoint. Clients hit this after
  // /content/register (which returns 202 with prescan_status="pending")
  // until prescan_status flips to "completed".
  router.get("/content/:ctid/prescan_status", asyncHandler((req, res) => {
    res.json(contentService.getPrescanStatus(req.params.ctid));
  }));

  router.post("/content/:ctid/verify", asyncHandler((req, res) => {
    res.status(202).json(contentService.verify(req.params.ctid, req.body));
  }));

  router.post("/content/:ctid/update-origin", asyncHandler((req, res) => {
    res.status(202).json(contentService.updateOrigin(req.params.ctid, req.body));
  }));

  router.post("/content/:ctid/update-urls", asyncHandler(async (req, res) => {
    res.status(202).json(await contentService.updateRegisteredUrls(req.params.ctid, req.body));
  }));

  router.post("/content/:ctid/retract", asyncHandler((req, res) => {
    res.status(202).json(contentService.retract(req.params.ctid, req.body));
  }));

  return router;
}

module.exports = { createRouter };
