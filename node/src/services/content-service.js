"use strict";

const {
  shake256, tipNormalize,
  generateCTID, verifyBodySignature, verifyTxId,
} = require("../../../shared/crypto");
const { nowMs, toIso, utcMonth } = require("../../../shared/time");
const { TX_TYPES, TIP_ID_TYPES, ORIGIN, ORIGIN_LABELS, ORIGIN_BASIS, HTTP_HEADERS, CONTENT_STATUS, PRESCAN_NOTES, REGISTER_CREDIT, PARENT_URL_LOOKUP, CONTENT_BY_URLS } = require("../../../shared/constants");
const { VERIFY_CAPS, SCORE_EVENTS, PRESCAN_WORKER } = require("../../../shared/protocol-constants");
const { regCreditSums, regCreditRemaining } = require("../reg-credit");
const contentRegisterSchema = require("../schemas/content-register");
const contentListSchema = require("../schemas/content-list");
const contentByUrlsSchema = require("../schemas/content-by-urls");
const { parseLookupRequest, LOOKUP } = require("../schemas/content-lookup");
const roster = require("../schemas/_org-members");
const { ingestFingerprint } = require("../perceptual/ingest");
const { maxDocumentPages } = require("../perceptual/document-pages");
const { findSimilarCtids, findSimilar: findSimilarWithSites, matchFingerprintItems, matchFingerprintItemsWithSites } = require("../perceptual/similar");
const { schemaError } = require("../schemas/_common");
const { validateTransaction } = require("../validators/tx-validator");
const rules = require("../validators/business-rules");
const { createUrlTakeovers } = require("./url-takeovers");
const { subjectTipIds } = require("../tx-attribution");
const { createRegisteredAgain, isNeverACopy } = require("./registered-again");
const { createSitePageLookup } = require("./site-page-lookup");
const { createIndexLane } = require("../perceptual/index-lane");
const { pageKeyOfPart } = require("../perceptual/site-ingest");
const { withTxId, buildPrescanDescriptor, orgIdBasisOf } = require("./helpers");
const contentType = require("./content-type");
// Imported via the module reference (not destructured) so tests can
// jest.spyOn(helpers, "preScanContent") to drive specific tier scenarios.
const helpers = require("./helpers");
const { validate } = require("../middleware/validate");
const { log } = require("../logger");

// Longest extras.title a list row carries; the record keeps the full text.
const LIST_TITLE_MAX = 300;
// Cut by code points, so an emoji is never split into a broken character.
function _clip(s, n) {
  return s.length <= n ? s : Array.from(s).slice(0, n).join("");
}

function createContentService({ dag, scoring, config, submitTx, assertAdmission = null, prescanJobs, mediaService, websitePages = null, mediaQuota = null }) {
  const urlTakeovers = createUrlTakeovers({ dag });
  const registeredAgain = createRegisteredAgain({ dag });
  const sitePages = createSitePageLookup({ dag });
  const indexLane = createIndexLane({ dag, log });

  // Pages of the signer's own protected website count against the site
  // owner's plan. One reservation per site; a refusal names the limit and
  // where to raise it. Unreachable billing lets the page through (see
  // services/website-pages-client.js).
  async function _reserveWebsitePages(urls, signerTipId, atMs, ctid) {
    if (!websitePages || !websitePages.enabled || !Array.isArray(urls) || !urls.length) return;
    const bySite = new Map();
    for (const u of urls) {
      const owner = rules.siteOwnerOf(dag, u, atMs);
      if (!owner) continue;
      const k = owner.domain;
      if (!bySite.has(k)) bySite.set(k, { owner, urls: [] });
      bySite.get(k).urls.push(u);
    }
    for (const { owner, urls: siteUrls } of bySite.values()) {
      const answer = await websitePages.reserve({
        owner_tip_id: owner.tip_id, signer_tip_id: signerTipId, domain: owner.domain, urls: siteUrls, ctid,
      });
      if (answer && answer.allowed === false) {
        const siteFull = answer.reason === "site_limit";
        throw schemaError(
          429,
          siteFull
            ? `${owner.domain} is beyond the number of websites on this plan`
            : `${owner.domain} has used this month's new pages on this plan`,
          siteFull ? "website_site_limit" : "website_page_limit",
          {
            domain: owner.domain, used: answer.used ?? null, limit: answer.limit ?? null,
            sites_used: answer.sites_used ?? null, sites_limit: answer.sites_limit ?? null,
            resets_at: answer.resets_at ?? null, upgrade_url: answer.upgrade_url || "/plans#websites",
          },
        );
      }
    }
  }

  // Plan page limit for the registration's largest document item (see
  // perceptual/document-pages.js). Asked only when there is a document item;
  // an unreachable billing service lets it through. The code must never be
  // fingerprint_kind_invalid, which clients answer by re-sending without
  // document items, as for a node that predates documents.
  async function _checkDocumentPages(fingerprints, signerTipId) {
    if (!mediaQuota || !mediaQuota.enabled || fingerprints == null) return;
    const pages = maxDocumentPages(contentRegisterSchema.parseFingerprintItems(fingerprints));
    if (!pages) return;
    const answer = await mediaQuota.checkDocPages({ tip_id: signerTipId, pages });
    if (answer && answer.allowed === false) {
      throw schemaError(413,
        "This document has more pages than the uploader's plan fingerprints",
        "document_pages_exceed_plan",
        { pages: answer.pages, max_pages: answer.max_pages });
    }
  }

  // Emails this signer signed in the UTC calendar month holding `atMs`: the
  // committed ones from the same monthly summary My Content shows, plus the
  // email registrations still waiting in this node's mempool.
  function _emailsThisMonth(signerTipId, atMs) {
    const { key: month, startMs: start } = utcMonth(atMs);
    let committed = 0;
    if (typeof dag.summarizeContent === "function") {
      const m = (dag.summarizeContent({ author: signerTipId, tz: "UTC" }).months || []).find(x => x.month === month);
      committed = m ? (m.emails || 0) : 0;
    }
    let pending = 0;
    if (typeof dag.getMempoolTxsByTipId === "function") {
      for (const t of dag.getMempoolTxsByTipId(signerTipId)) {
        // A tx that already committed is counted above; never twice.
        if (t.tx_type === TX_TYPES.REGISTER_CONTENT && t.data && contentRegisterSchema.isEmailExtras(t.data.extras)
            && Number(t.timestamp) >= start && !(typeof dag.getContent === "function" && dag.getContent(t.data.ctid))) pending++;
      }
    }
    return committed + pending;
  }

  // The same total as adding _emailsThisMonth over every TIP-ID in `team`, in
  // one pass over content and one over the mempool, so a pool check stays fast
  // for a large organization.
  function _poolEmailsThisMonth(team, atMs) {
    if (typeof dag.countEmailsByAuthors !== "function" || typeof dag.getMempoolTxs !== "function") {
      let sum = 0;
      for (const p of team) sum += _emailsThisMonth(p, atMs);
      return sum;
    }
    const { startMs: start, nextStartMs: end } = utcMonth(atMs);
    const weight = new Map();
    for (const p of team) weight.set(p, (weight.get(p) || 0) + 1);
    let total = 0;
    for (const [author, n] of dag.countEmailsByAuthors([...weight.keys()], start, end)) total += n * (weight.get(author) || 0);
    for (const t of dag.getMempoolTxs()) {
      // A tx that already committed is counted above; never twice.
      if (!(t && t.tx_type === TX_TYPES.REGISTER_CONTENT && t.data && contentRegisterSchema.isEmailExtras(t.data.extras)
          && Number(t.timestamp) >= start && !(typeof dag.getContent === "function" && dag.getContent(t.data.ctid)))) continue;
      for (const id of new Set(subjectTipIds(t))) total += weight.get(id) || 0;
    }
    return total;
  }

  // Signed emails a month by plan (Free 100, Plus 500;
  // since 2026-11-19 Pro 5,000 and Max 10,000). The allowance comes from the
  // operator's billing service; the count from this node's own records. Asked
  // only for an email; an unreachable billing service, or one whose limits
  // have not started, lets it through.
  //
  // A licensed organization's emails are one pool (node 2.9.10, founder
  // 2026-11-19): when the answer carries pool {org_tip_id, limit}, the month's
  // emails of that organization's TIP-ID and of its active team members on
  // this node's records add up to at most pool.limit. Each member is still
  // held to answer.limit (500). The pool applies only to a signer who is that
  // organization or one of its active members here; otherwise it is ignored.
  async function _checkEmailSigns(extras, signerTipId, atMs) {
    if (!mediaQuota || !mediaQuota.enabled || typeof mediaQuota.checkEmailSigns !== "function") return;
    if (!contentRegisterSchema.isEmailExtras(extras)) return;
    const answer = await mediaQuota.checkEmailSigns({ tip_id: signerTipId });
    if (!answer || answer.enforced !== true || typeof answer.limit !== "number") return;
    const resetsAt = Math.floor(utcMonth(atMs).nextStartMs / 1000);
    const upgradeUrl = answer.upgrade_url || "https://vp.theailab.org/plans#personal";
    const used = _emailsThisMonth(signerTipId, atMs);
    if (used >= answer.limit) {
      throw schemaError(429,
        `This TIP-ID has signed ${answer.limit.toLocaleString("en-US")} emails this month, all that its plan includes. ` +
        "The count starts again on the 1st, or choose a plan with more emails at vp.theailab.org/plans.",
        "email_sign_limit",
        { used, limit: answer.limit, resets_at: resetsAt, upgrade_url: upgradeUrl });
    }
    const pool = answer.pool;
    if (!pool || typeof pool.limit !== "number" || !Number.isFinite(pool.limit) || !roster.isTipId(pool.org_tip_id)) return;
    const org = pool.org_tip_id;
    const members = roster.activeMembers(dag, org).map((r) => r.member_tip_id).filter((m) => m !== org);
    if (signerTipId !== org && !members.includes(signerTipId)) return;
    const total = _poolEmailsThisMonth([org, ...members], atMs);
    if (total < pool.limit) return;
    throw schemaError(429,
      `This organization has signed ${pool.limit.toLocaleString("en-US")} emails this month, all that its license includes. ` +
      "The count starts again on the 1st.",
      "email_sign_pool_limit",
      { used: total, limit: pool.limit, org_tip_id: org, resets_at: resetsAt, upgrade_url: upgradeUrl });
  }

  // Enqueue the prescan job for the worker. The job payload carries
  // everything the worker needs (text, origin_code, resolved content_type,
  // creator history calibration). Non-OH origins still enqueue — the
  // worker / classifier-client will short-circuit them with prob=0.
  // Enqueue failure is operational, not fatal — registration still
  // succeeds; the failover trigger will eventually pick the content up
  // if PRESCAN_COMPLETED never arrives. No-op when prescanJobs isn't
  // wired (legacy paths / certain test setups).
  //
  // Email registrations are private: the job carries no text and an
  // `email` flag, and the worker completes it with the skipped verdict
  // without calling the AI origin classifier. The queue row is the one
  // place a registration's text would otherwise be kept. A page signed on
  // the signer's own protected site (`sitePage`) is skipped the same way.
  function _enqueuePrescanJob({ ctid, content, origin_code, signer_tip_id, ctypeResolution, media, email = false, sitePage = false }) {
    if (!prescanJobs) return;
    try {
      const verifiedOhCount = dag.getContentByAuthor(signer_tip_id)
        .filter(c => c.origin_code === ORIGIN.OH && c.status === CONTENT_STATUS.VERIFIED)
        .length;
      prescanJobs.enqueue({
        ctid,
        payload: {
          text: email || sitePage ? "" : (content || ""),
          ...(email ? { email: true } : {}),
          ...(sitePage ? { site_page: true } : {}),
          origin_code,
          content_type: ctypeResolution.contentType,
          content_type_meta: {
            hint_provided: ctypeResolution.hintProvided || null,
            resolution: ctypeResolution.resolution,
            platform_strategy: ctypeResolution.platformStrategy || null,
          },
          creator_cleared_count: verifiedOhCount,
          author_tip_id: signer_tip_id,
          // M3 — media references (media_id + mime). Worker fetches bytes
          // from mediaStorage at scan time; refs keep the queue row small.
          media: Array.isArray(media) ? media : [],
        },
      });
    } catch (err) {
      log.warn(`prescan-jobs enqueue failed for ${ctid}: ${err.message || err}`);
    }
  }

  // A page the signer, or a member of the owning organization, signs on its own
  // protected site: the origin is the owner's statement, and a site can have
  // thousands of pages, so it is not sent to the AI classifier.
  function _isOwnSitePage(fingerprints, signerTipId, atMs) {
    if (fingerprints == null) return false;
    let items;
    try {
      items = contentRegisterSchema.parseFingerprintItems(fingerprints);
    } catch {
      return false;
    }
    return items.some((it) => {
      if (it?.perceptual?.kind !== "web-page") return false;
      const owner = rules.siteOwnerOf(dag, it.perceptual.url, atMs);
      return !!owner && rules.mayPublishOn(dag, owner, signerTipId);
    });
  }

  // An email's text never enters the text indexes. Clients send no text
  // fingerprint for email; one that arrives anyway (a text item, or a
  // document or web-page item, which carry text and passages) is dropped here. Its slot
  // becomes null so the remaining items keep their component index.
  function _withoutTextItems(items) {
    return items.map(it => {
      const kind = it && it.perceptual && it.perceptual.kind;
      return kind === "text" || kind === "document" || kind === "web-page" ? null : it;
    });
  }

  // Ingest the client's perceptual fingerprints envelope into the off-DAG
  // near-dup index, locally on this node. The envelope was already shape- and
  // commit-verified in validateRequest. Recover the ordered items[] and ingest
  // each component's `perceptual` object keyed by position. Per-component
  // fire-and-forget (async, off-DAG, advisory) — a failure must not affect the
  // registration. No-op when the request carried no fingerprints.
  function _ingestRequestFingerprints(ctid, fingerprints, createdAt, mediaCount, owner, email = false) {
    // A media registration that lands with fewer media fingerprints than media
    // items is invisible to near-duplicate matching, and today it fails
    // silently — the only way to notice is joining content against phash_code
    // by hand. Cannot be a rejection: the envelope is optional by design, a
    // reject-tier component is a legitimate answer, and the blob never rides
    // the tx so consensus could not enforce it anyway. So: report it. See #262
    // for the counter this warn is a stand-in for.
    if (fingerprints == null) {
      if (mediaCount > 0) {
        log.warn(`perceptual: ${ctid} has ${mediaCount} media but sent NO fingerprints envelope — not near-dup indexable`);
      }
      return;
    }
    let items;
    try {
      items = contentRegisterSchema.parseFingerprintItems(fingerprints);
    } catch (err) {
      log.warn(`perceptual ingest: recover failed for ${ctid}: ${err.error || err.message}`);
      return;
    }
    if (email) items = _withoutTextItems(items);
    const mediaFps = items.filter(it => it?.perceptual && it.perceptual.kind !== "text" && it.perceptual.kind !== "web-page").length;
    if (mediaCount > mediaFps) {
      log.warn(`perceptual: ${ctid} has ${mediaCount} media but only ${mediaFps} media fingerprint(s) — ${mediaCount - mediaFps} dropped`);
    }
    // Fast-path skip if this ctid is already indexed (it was registered before;
    // the commit-handler is first-wins, so a re-registration never creates a new
    // record anyway). This is an optimisation, not the correctness guarantee:
    // every derived store write is idempotent (perceptual_fingerprint/audio_clip
    // upsert, minhash_band/audio_landmark/phash_code ignore-on-conflict by their
    // natural key), so a re-ingest that slips past this check (e.g. an all-reject
    // component 0) cannot duplicate rows. Runs in the background, in the index lane;
    // getPerceptualFingerprint may be sync (SQLite/Memory) or async (Knex).
    indexLane.enqueue(ctid, async () => {
      if (await dag.getPerceptualFingerprint(ctid, 0)) return; // already indexed — keep older
      for (let i = 0; i < items.length; i++) {
        const fp = items[i] && items[i].perceptual;
        if (!fp) continue;
        await ingestFingerprint(dag, fp, { ctid, componentIdx: i, createdAt, owner });
      }
    });
  }

  // One warning card, same shape as _similarCard so the FE reuses one component;
  // match_type is "exact_normalized" (score 1 by definition) or "perceptual".
  function _nearDupCard(match, matchType) {
    const rec = dag.getContent(match.ctid);
    if (!rec) return null;
    const author = dag.getIdentity(rec.author_tip_id);
    return {
      ctid: match.ctid,
      match_type: matchType,
      origin_code: rec.origin_code,
      origin_label: ORIGIN_LABELS[rec.origin_code] || rec.origin_code,
      author_tip_id: rec.author_tip_id,
      author_name: (author && author.creator_name) || null,
      status: rec.status,
      registered_at: rec.registered_at,
      similarity: matchType === "exact_normalized"
        ? { score: 1 }
        : {
          ...match.metric, // raw per-modality figures; spread FIRST so the fields below always win
          score: Math.round(match.score * 1000) / 1000,
          modality: match.modality,
          component_idx: match.component_idx,
        },
    };
  }

  // Advisory two-layer near-dup lookup: step 0 exact content_hash (committed +
  // mempool-pending), step 1 perceptual via the request's fingerprint envelope.
  // Never blocks: every failure degrades to "no warning".
  // One card per archived site page: its newest matching version, named by the
  // snapshot that first archived that version (`seq`) and the last snapshot still
  // holding it (`last_seen_seq`). Off-site pages never show.
  async function _siteCards(hits, limit) {
    const byPage = new Map();
    for (const h of hits) {
      const page = await dag.getSitePage(pageKeyOfPart(h.ctid));
      if (!page || Number(page.offsite)) continue;
      const snap = dag.getSiteSnapshot(page.snapshot_tx);
      if (!snap) continue;
      const k = `${page.domain} ${page.url}`;
      const prev = byPage.get(k);
      if (prev && prev.seq >= snap.seq) continue;
      const last = await dag.getSitePartLastSeq(h.ctid);
      byPage.set(k, {
        domain: page.domain, url: page.url, seq: snap.seq, last_seen_seq: Math.max(snap.seq, Number(last) || 0),
        snapshot_tx: snap.tx_id, captured_at: snap.captured_at, signer_tip_id: snap.signer_tip_id,
        similarity: { ...h.metric, score: Math.round(h.score * 1000) / 1000, modality: h.modality },
      });
    }
    return [...byPage.values()]
      .sort((a, b) => (b.similarity.score - a.similarity.score) || (a.url < b.url ? -1 : a.url > b.url ? 1 : 0))
      .slice(0, limit);
  }

  async function _findNearDuplicates({ ctid, contentHash, fingerprints, owner, email = false }) {
    const out = [];
    let sites = [];
    const seen = new Set([ctid]); // never report the registration itself
    // step 0a , committed exact matches (indexed content_hash lookup;
    // Promise.resolve because the store may be sync (SQLite/Memory) or async).
    try {
      const exact = (await Promise.resolve(dag.getContentByHash(contentHash))) || [];
      for (const rec of exact) {
        if (seen.has(rec.ctid)) continue;
        seen.add(rec.ctid);
        const card = _nearDupCard({ ctid: rec.ctid }, "exact_normalized");
        if (card) out.push(card);
      }
    } catch (err) {
      log.warn(`near-dup exact check failed for ${ctid}: ${err.message || err}`);
    }
    // step 0b: mempool-pending exact matches close the same-round race (mirrors
    // _pendingUrlConflict); no row exists yet, so the card builds from tx.data.
    try {
      if (typeof dag.getMempoolTxs === "function") {
        for (const t of dag.getMempoolTxs()) {
          if (t.tx_type !== TX_TYPES.REGISTER_CONTENT || !t.data) continue;
          if (t.data.content_hash !== contentHash || seen.has(t.data.ctid)) continue;
          seen.add(t.data.ctid);
          // Derive the author exactly as commit-handler will (authors[0].tip_id,
          // not signer_tip_id) so the card names the same author post-commit.
          const authorTipId = (Array.isArray(t.data.authors) && t.data.authors[0] && t.data.authors[0].tip_id)
            || t.data.signer_tip_id;
          const author = dag.getIdentity(authorTipId);
          out.push({
            ctid: t.data.ctid,
            match_type: "exact_normalized",
            origin_code: t.data.origin_code,
            origin_label: ORIGIN_LABELS[t.data.origin_code] || t.data.origin_code,
            author_tip_id: authorTipId,
            author_name: (author && author.creator_name) || null,
            status: "pending_commit",
            registered_at: t.timestamp,
            similarity: { score: 1 },
          });
        }
      }
    } catch (err) {
      log.warn(`near-dup mempool check failed for ${ctid}: ${err.message || err}`);
    }
    // step 1 , perceptual near-dups from the request's own envelope.
    if (fingerprints != null) {
      try {
        const parsed = contentRegisterSchema.parseFingerprintItems(fingerprints);
        const items = email ? _withoutTextItems(parsed) : parsed;
        const found = await matchFingerprintItemsWithSites(dag, items, { excludeCtid: ctid, owner });
        sites = await _siteCards(found.sites, 5);
        for (const hit of found.content) {
          // An exact hit is the stronger signal , don't double-report.
          if (seen.has(hit.ctid)) continue;
          seen.add(hit.ctid);
          const card = _nearDupCard(hit, "perceptual");
          if (card) out.push(card);
        }
      } catch (err) {
        log.warn(`near-dup perceptual check failed for ${ctid}: ${err.message || err}`);
      }
    }
    return { cards: out, sites };
  }

  // True if this signer already has a REGISTER_CONTENT for this exact ctid in
  // the mempool (submitted, not yet committed). canRegisterContent only sees
  // COMMITTED content, so this closes the rapid-resubmit race where an identical
  // registration would slip through and get its fingerprints optimistically
  // re-ingested before the commit-handler (first-wins) drops it.
  function _isRegistrationPending(ctid, signerTipId) {
    if (typeof dag.getMempoolTxsByTipId !== "function") return false;
    return dag.getMempoolTxsByTipId(signerTipId)
      .some(t => t.tx_type === TX_TYPES.REGISTER_CONTENT && t.data && t.data.ctid === ctid);
  }

  // First pending REGISTER_CONTENT (any signer) that already claims one of
  // `urls` under a DIFFERENT ctid, or null. Complements the committed-state
  // URL-exclusivity check in rules.canRegisterContent.
  function _pendingUrlConflict(urls, ctid) {
    if (!Array.isArray(urls) || urls.length === 0) return null;
    if (typeof dag.getMempoolTxs !== "function") return null;
    const wanted = new Set(urls.filter(u => typeof u === "string" && u));
    if (wanted.size === 0) return null;
    for (const t of dag.getMempoolTxs()) {
      if (t.tx_type !== TX_TYPES.REGISTER_CONTENT || !t.data || t.data.ctid === ctid) continue;
      const hit = (Array.isArray(t.data.registered_urls) ? t.data.registered_urls : [])
        .find(u => wanted.has(u));
      if (hit) return { url: hit, ctid: t.data.ctid };
    }
    return null;
  }

  // Author reward +REGISTER_CREDIT.BASE per registration. Best-effort only: the
  // committed-only read lags under a burst, so the commit-handler is the real
  // cap authority and drops any that raced past.
  function _emitRegistrationCredit(authorTipId, ctid, relatedTxId) {
    const now = nowMs();
    if (!authorTipId || now < REGISTER_CREDIT.ACTIVATION_MS) return;

    const credits = dag.getTxsByType(TX_TYPES.SCORE_UPDATE);
    const delta = regCreditRemaining(regCreditSums(credits, authorTipId, now));
    if (delta <= 0) return;

    submitTx(scoring.buildScoreUpdateTx({
      tipId: authorTipId, delta,
      reason: `${REGISTER_CREDIT.AWARD_REASON_PREFIX}${ctid}`,
      ctid, relatedTxId, timestamp: now, config,
    }));
  }

  async function register(body) {
    contentRegisterSchema.validateRequest(body, {
      mediaLimits: config.mediaLimits, dag, activationMs: config.orgMembersActivationMs,
      authorExtraRolesActivationMs: config.authorExtraRolesActivationMs,
    });

    const {
      signer_tip_id, origin_code, content, signature,
    } = body;
    const identity = contentRegisterSchema.resolveSigner(signer_tip_id, dag);

    // M3 — validate each media[] reference exists in storage with matching
    // mime, dedup on media_id, return canonical list for downstream use.
    // Throws 404 / 400 before signature verify so clients see a clear error.
    const resolvedMedia = mediaService
      ? await mediaService.resolveRefs(body.media)
      : (Array.isArray(body.media) ? body.media.map(m => ({ media_id: m.media_id, mime: String(m.mime).toLowerCase() })) : []);

    // CNA-MIX-1: derive the media canonical hash from the resolved media[]
    // when present; fall back to client-supplied legacy field. The derived
    // value MUST match what the client signed — if both are sent and
    // differ, reject as a tampering signal.
    const derivedMch = contentRegisterSchema.mediaCanonicalHash(resolvedMedia);
    if (body.media_canonical_hash && derivedMch && body.media_canonical_hash !== derivedMch) {
      throw schemaError(
        400,
        "media_canonical_hash does not match shake256 of media[].media_id concatenation",
        "media_canonical_hash_mismatch",
      );
    }
    const media_canonical_hash = derivedMch || body.media_canonical_hash || null;

    // The client signs over content_hash, which combines media + text per
    // CNA-MIX-1. Server reproduces the same formula deterministically, except
    // for a hash-only email, whose text it never receives.
    const hashOnly = contentRegisterSchema.isHashOnlyEmail(body);
    const textHashFull = content ? shake256(tipNormalize(content)) : shake256("");
    const contentHashFull = hashOnly ? body.content_hash
      : media_canonical_hash ? shake256(media_canonical_hash + textHashFull)
      : textHashFull;
    // CTID short hash derives from the full canonical hash so it covers
    // every modality (text, media, mixed). Earlier branching on raw inputs
    // collided on same-text-different-media posts. shake256 output is
    // already uniformly distributed hex, so a 14-char prefix is fine.
    const contentHashShort = contentHashFull.slice(0, 14);

    // ── Signature verification ─────────────────────────────────────────────
    const canonicalPayload = contentRegisterSchema.buildSigningPayload(body, contentHashFull);
    if (!contentRegisterSchema.verifySignature(canonicalPayload, signature, identity.public_key)) {
      throw schemaError(403, "Content signature verification failed", "signature_invalid");
    }
    // Email registration, read from the signed extras (shape checked in
    // validateRequest). Any text was needed above for content_hash; from
    // here on it reaches no classifier, index, table or tx.
    const email = contentRegisterSchema.isEmailExtras(canonicalPayload.extras);

    // ── Async prescan ───────────────────────────────────────────────────
    // Resolve content_type (publisher's signed hint → server-derived from
    // request shape → server validation/auto-correct). Result is recorded
    // on the prescan job's payload and ends up on PRESCAN_COMPLETED later;
    // REGISTER_CONTENT only carries the hint (publisher's declaration).
    const ctypeResolution = contentType.resolve({
      text: content,
      media: resolvedMedia,
      content_type_hint: body.content_type_hint || null,
      hash_only_email: hashOnly,
      // First registered URL drives platform-based resolution
      // (twitter.com → MIXED, youtube.com → video, etc.). See
      // shared/platforms.js for the strategy table.
      registered_url: Array.isArray(canonicalPayload.registered_urls) && canonicalPayload.registered_urls.length > 0
        ? canonicalPayload.registered_urls[0]
        : null,
    });
    const registeredAt = nowMs();
    const ctid = generateCTID(origin_code, contentHashShort, signer_tip_id);

    // Owner takeover: addresses this registration wins back from other
    // records (protected site, owner or team only). Declared on the tx and
    // re-checked against committed state at commit.
    const plan = rules.urlTakeoverPlan(dag, {
      signer_tip_id, ctid, urls: canonicalPayload.registered_urls, at_ms: registeredAt,
    });
    const urlTakeovers = plan.takeovers && plan.takeovers.length ? plan.takeovers : undefined;
    const { valid, error } = rules.canRegisterContent(dag, {
      signer_tip_id, ctid, origin_code,
      registered_urls: canonicalPayload.registered_urls, at_ms: registeredAt, url_takeovers: urlTakeovers,
      extras: canonicalPayload.extras, parent_url: canonicalPayload.parent_url, content_hash: contentHashFull,
    });
    if (!valid) throw schemaError(error.status, error.message, error.code, error.details);

    // In-flight dedup (committed dedup is canRegisterContent above).
    if (_isRegistrationPending(ctid, signer_tip_id)) {
      throw schemaError(409, `Content already pending registration (CTID: ${ctid})`, "content_registration_pending");
    }
    // In-flight URL exclusivity — canRegisterContent only sees COMMITTED
    // content, so a second registration claiming the same URL could slip
    // in while the first sits in the mempool. Best-effort scan across ALL
    // pending REGISTER_CONTENT txs (any signer); the commit-handler's
    // canRegisterContent call is the authoritative first-wins gate for
    // anything that races past this.
    const pendingUrlHit = _pendingUrlConflict(canonicalPayload.registered_urls, ctid);
    if (pendingUrlHit) {
      throw schemaError(
        409,
        `URL already pending registration (CTID: ${pendingUrlHit.ctid}): ${pendingUrlHit.url}`,
        "url_already_registered",
      );
    }

    // Signed and otherwise registrable: only now ask whether the signer's plan
    // fingerprints a document this long, so nobody can probe plans unsigned.
    // Before the website reservation, which counts the page.
    await _checkDocumentPages(body.fingerprints, signer_tip_id);

    // Signed emails a UTC month by plan (node 2.9.8). Same place and reason
    // as the page check: signed and registrable first, so plans cannot be probed.
    await _checkEmailSigns(canonicalPayload.extras, signer_tip_id, registeredAt);

    // Last gate before the tx exists: every check that can refuse for free
    // has passed, so a counted page is one that is about to register.
    // A page refused for a busy node must not stay counted against the owner's plan.
    if (assertAdmission) assertAdmission();
    await _reserveWebsitePages(canonicalPayload.registered_urls, signer_tip_id, registeredAt, ctid);

    const assignedNodeId = config.nodeRegisteredId || config.nodeId || null;

    const txBody = {
      tx_type: TX_TYPES.REGISTER_CONTENT, timestamp: registeredAt,
      data: {
        // ── Server-derived / informational fields ─────────────────
        // origin_code + content_hash mirror the canonical signed values
        // (verifier needs them on tx.data to rebuild the payload).
        // origin_label is derived at response time from origin_code —
        // not stored on tx.data. author_tip_id is derived at persist
        // time from signer_tip_id — see commit-handler REGISTER_CONTENT.
        ctid, origin_code: canonicalPayload.origin_code,
        content_hash: contentHashFull,
        // Async-prescan slots — verdict lands later via PRESCAN_COMPLETED.
        // Defaults match the content row's schema defaults so legacy
        // commit-handler paths keep working.
        prescan_status: "pending",
        prescan_assigned_node_id: assignedNodeId,
        content_type_hint: ctypeResolution.hintProvided || null,
        // Passthrough — clients MAY send override=true as an explicit
        // ack-of-warning signal. Defaults to false when omitted; not
        // gated, so registration succeeds either way. The field is kept
        // on the tx row for now while the post-registration warning UX
        // is being validated end-to-end.
        override: !!body.override,
        // Length of the normalized text, counted by this node. Advisory and
        // not signed, like override: it only decides whether an exact copy
        // of short text ("gm") raises an alert for the first author (see
        // services/registered-again.js). Never changes what commits. Absent
        // for an email: its length is private too.
        ...(email ? {} : { text_chars: content ? tipNormalize(content).length : 0 }),

        // ── CNA-2.2 signed canonical fields (mirror canonicalPayload
        //    so commit-handler can replay buildSigningPayload(d, d.content_hash))
        cna_version: canonicalPayload.cna_version,
        attribution_mode: canonicalPayload.attribution_mode,
        authors: canonicalPayload.authors,
        extras: canonicalPayload.extras,
        registered_urls: canonicalPayload.registered_urls,
        signer_tip_id: canonicalPayload.signer_tip_id,
        // ── M3 media references. Not in the signed payload — content_hash
        //    already commits to media via CNA-MIX-1 (shake256(mch + textHash)).
        //    Persisted on tx.data so commit-handler can mirror onto the
        //    content row and the worker can resolve bytes from storage.
        media: resolvedMedia,
        media_canonical_hash,
        // ── Perceptual fingerprint commitment (advisory, off-DAG near-dup
        //    index). ONLY the signed 32-byte fingerprint_commit rides the tx —
        //    it's a signed field (mirrored so commit-handler can rebuild the
        //    payload), and stays tiny so it never burdens consensus. The bulky
        //    `fingerprints` envelope is NOT on tx.data; it's ingested locally
        //    below from the request body. Cross-node distribution is a later
        //    step (replicate the off-DAG rows, keyed to this on-chain commit).
        ...(canonicalPayload.fingerprint_commit
          ? { fingerprint_commit: canonicalPayload.fingerprint_commit }
          : {}),
        // ── Optional signed parent context. Same strip rule as the
        //    commit above: absent when the client didn't send it, so
        //    tx.data stays byte-identical to pre-parent_url registrations.
        ...(canonicalPayload.parent_url
          ? { parent_url: canonicalPayload.parent_url }
          : {}),
        // ── Owner takeover, same strip rule: present only when this
        //    registration wins addresses back (not part of the signature;
        //    commit recomputes it from committed state and must agree).
        ...(urlTakeovers ? { url_takeovers: urlTakeovers } : {}),
      },
      // GH #51 — signer's ML-DSA-65 signature lives at tx.signature.
      signature,
    };
    const signedTx = withTxId(txBody, dag);
    const validation = validateTransaction(signedTx, dag, {});
    if (!validation.valid) throw schemaError(400, validation.errors, "tx_validation_failed");

    submitTx(signedTx);

    // Paired registration reward (single-channel): capped +1 to the author.
    // None for an email: nobody can dispute it, so the credit could never be
    // reversed. Nodes emit credits, so stopping it here needs no commit rule.
    if (!email) _emitRegistrationCredit(signer_tip_id, ctid, signedTx.tx_id);

    // Near-dup advisory rides the register response; computed before this
    // registration's own ingest, so only pre-existing content can surface.
    // The record's owner as commit-handler will store it (primary byline, else signer).
    const owner = (canonicalPayload.authors[0] && canonicalPayload.authors[0].tip_id) || signer_tip_id;
    const { cards: nearDuplicates, sites: nearDuplicateSites } = await _findNearDuplicates({
      ctid, contentHash: contentHashFull, fingerprints: body.fingerprints, owner, email,
    });
    if (nearDuplicates.length > 0) {
      log.info(`Near-duplicate warning for ${ctid}: ${nearDuplicates.length} match(es), best: ${nearDuplicates[0].ctid} (${nearDuplicates[0].match_type})`);
    }

    // Perceptual fingerprints: ingest locally into the off-DAG index. The blob
    // lives only in the request body (validated + commit-checked in
    // validateRequest), never on tx.data — so only this receiving node indexes
    // it for now. Fire-and-forget: advisory, must not delay the response;
    // reject-tier items skip themselves in buildIngestRows.
    _ingestRequestFingerprints(ctid, body.fingerprints, registeredAt, resolvedMedia.length, owner, email);

    _enqueuePrescanJob({
      ctid, content, origin_code, signer_tip_id, ctypeResolution,
      media: resolvedMedia, email,
      sitePage: !email && _isOwnSitePage(body.fingerprints, signer_tip_id, registeredAt),
    });

    const status = CONTENT_STATUS.PENDING_PRESCAN;
    log.info(`Content proposed: ${ctid} (origin: ${origin_code}, signer: ${signer_tip_id}, content_type: ${ctypeResolution.contentType})`);

    // Note: direct dag.saveContent happens in commit-handler when the tx
    // commits via consensus. API returns 202-style "proposed" so client
    // knows to expect async finalization.
    return {
      ctid, origin_code, origin_label: ORIGIN_LABELS[origin_code],
      // origin_code at registration is the original (ctid prefix
      // encodes it). origin_changed is always false here — present
      // for symmetry with the resolve() response shape so the FE
      // can branch on a single field on both paths.
      original_origin_code: origin_code,
      origin_changed: false,
      content_hash: contentHashFull, signer_tip_id, tx_id: signedTx.tx_id,
      registered_at: registeredAt, status,
      confirmation: "proposed",
      // Advisory near-duplicate cards; empty = no matches. Never blocks the
      // registration and never affects the matched content's ctid.
      near_duplicates: nearDuplicates,
      // Archived site pages this content resembles (latest snapshot per page).
      near_duplicate_sites: nearDuplicateSites,
      author_name: identity?.creator_name || null,
      registered_urls: canonicalPayload.registered_urls,
      parent_url: canonicalPayload.parent_url || null,
      // ── Async prescan ─────────────────────────────────────────────
      // No verdict yet — client polls the prescan_status endpoint until
      // PRESCAN_COMPLETED commits and the row's prescan_status flips
      // to "completed".
      prescan_status: "pending",
      prescan_poll_url: `/v1/content/${encodeURIComponent(ctid)}/prescan_status`,
      prescan_poll_after_ms: PRESCAN_WORKER.POLL_AFTER_MS,
      prescan_poll_max_attempts: PRESCAN_WORKER.POLL_MAX_ATTEMPTS,
      content_type_hint: ctypeResolution.hintProvided || null,
      http_headers: {
        [HTTP_HEADERS.AUTHOR]: signer_tip_id, [HTTP_HEADERS.CONTENT]: ctid,
        [HTTP_HEADERS.ORIGIN]: ORIGIN_LABELS[origin_code].toLowerCase().replace(/ /g, "-"),
        [HTTP_HEADERS.TRUST_SCORE]: scoring.getScore(signer_tip_id).score.toString(),
        [HTTP_HEADERS.SIGNATURE]: signature,
      },
      meta_tags: {
        "tip:author": signer_tip_id, "tip:content": ctid,
        "tip:origin": ORIGIN_LABELS[origin_code].toLowerCase().replace(/ /g, "-"),
        "tip:score": scoring.getScore(signer_tip_id).score.toString(),
        "tip:status": "PENDING_PRESCAN",
      },
    };
  }

  // Stored perceptual fingerprints (off-DAG, immutable once ingested), shaped
  // for verifiers: envelope parsed, optional modality filter, optional video
  // frame thinning so a long video's reference stays small on the wire.
  async function _projectFingerprints(ctid, opts) {
    const rows = await dag.getPerceptualFingerprints(ctid);
    const out = [];
    for (const r of rows) {
      if (opts.modalities && !opts.modalities.includes(r.modality)) continue;
      let fp = r.fingerprint;
      if (typeof fp === "string") {
        try { fp = JSON.parse(fp); } catch { continue; }
      }
      if (r.modality === "video" && opts.videoEvery > 1 && Array.isArray(fp.features)) {
        fp = { ...fp, features: fp.features.filter((_, i) => i % opts.videoEvery === 0), thinned_every: opts.videoEvery };
      }
      out.push({
        component_idx: r.component_idx,
        modality: r.modality,
        profile: r.profile,
        quality: r.quality ?? null,
        fingerprint: fp,
      });
    }
    return out;
  }

  async function resolve(ctid, opts = {}) {
    const rec = dag.getContent(ctid);
    if (!rec) throw schemaError(404, "Content record not found", "content_not_found");

    // Public storage facts per media item (existence + size + the
    // server-detected mime). Metadata only — the bytes themselves stay
    // behind the role-gated media-access endpoint. Lets any viewer
    // confirm "the referenced object really is held by this node"
    // without revealing content.
    let enrichedMedia = rec.media;
    if (Array.isArray(rec.media) && rec.media.length > 0) {
      // Per-file AI scores from the verdict tx (media_results). The
      // collapsed headline probability lives on the content row; the
      // per-file evidence survives here even after the bytes are
      // retention-deleted or the classifier model moves on.
      const scoreById = new Map();
      const verdicts = dag.getTxsByTypeAndCtid(TX_TYPES.PRESCAN_COMPLETED, ctid);
      const latestVerdict = verdicts.length ? verdicts[verdicts.length - 1] : null;
      for (const mr of latestVerdict?.data?.media_results || []) {
        scoreById.set(mr.media_id, mr);
      }

      enrichedMedia = await Promise.all(rec.media.map(async (m) => {
        const score = scoreById.get(m.media_id);
        const base = {
          ...m,
          ai_probability: score ? score.probability : null,
          ai_provider: score ? score.provider : null,
        };
        if (!mediaService) return { ...base, stored: null, size: null };
        try {
          const head = await mediaService.head(m.media_id);
          return { ...base, stored: !!head?.exists, size: head?.exists ? head.size : null };
        } catch {
          return { ...base, stored: null, size: null };
        }
      }));
    }

    const tx = rec.tx_id ? dag.getTx(rec.tx_id) : null;
    const txValid = tx ? verifyTxId(tx) : false;
    const author = dag.getIdentity(rec.author_tip_id);
    const revocation = dag.getRevocation(rec.author_tip_id);
    const authorValid = !!author && author.status === "active" && !revocation;
    const authorRevocation = _buildAuthorRevocation(revocation);

    // Materialized read-model columns (maintained in commit-handler, rebuildable
    // from the DAG). O(1) vs an O(n) tx scan per content-detail read.
    const verifyCount = rec.verification_count || 0;
    const disputeCount = rec.dispute_count || 0;

    // The ctid embeds the original origin_code at registration time
    // (see crypto.generateCTID). That's an immutable record of what
    // the creator first declared, even after UPDATE_ORIGIN rewrites
    // the row's origin_code. The FE uses `origin_changed` to suppress
    // the prescan warning banner and disable the change-origin CTA.
    const ctidOriginMatch = typeof rec.ctid === "string" ? rec.ctid.match(/^tip:\/\/c\/([A-Z]+)-/) : null;
    const originalOriginCode = ctidOriginMatch ? ctidOriginMatch[1] : null;
    const originChanged = !!originalOriginCode && originalOriginCode !== rec.origin_code;

    // Similar-content cards only on request: the extension fetches a record for
    // every post it verifies and never shows them. Advisory, never breaks the record.
    let similar = null;
    if (opts.includeSimilar) {
      try {
        similar = (await findSimilarCtids(dag, ctid, { limit: 5 })).map(_similarCard).filter(Boolean);
      } catch (err) {
        similar = [];
        log.warn(`similar-content lookup failed for ${ctid}: ${err.message || err}`);
      }
    }

    const out = {
      ...rec,
      media: enrichedMedia,
      origin_label: ORIGIN_LABELS[rec.origin_code] || rec.origin_code,
      origin_basis: _originBasis(rec),
      is_email: contentRegisterSchema.isEmailExtras(rec.extras),
      original_origin_code: originalOriginCode,
      origin_changed: originChanged,
      parent_url: rec.parent_url || null,
      author_name: (author && author.creator_name) || null,
      author_score: scoring.getScore(rec.author_tip_id).score,
      author_tier: scoring.getScore(rec.author_tip_id).tier.name,
      verify_count: verifyCount,
      dispute_count: disputeCount,
      verification: {
        tx_exists: !!tx, tx_id_valid: txValid,
        author_valid: authorValid, author_revocation: authorRevocation, on_dag: true,
      },
      review_history: _projectReviewHistory(ctid),
      appeal_pending: _isAppealPending(ctid),
      publisher: _publisherOf(rec),
      authors_resolved: _resolveAuthors(rec),
      // Content-state half of the update-urls gate, from the same list the rule
      // enforces. The caller still adds "am I the author?" (resolve is public).
      can_update_urls: rules.UPDATE_URLS_ALLOWED_STATUSES.includes(rec.status),
      prescan: buildPrescanDescriptor({
        preScan: {
          tier: rec.prescan_tier,
          probability: rec.prescan_probability,
          flagged: rec.prescan_flagged,
        },
        originCode: rec.origin_code,
        registeredAt: rec.registered_at,
        originChanged,
      }),
      prescan_note: PRESCAN_NOTES[rec.prescan_tier] || null,
      consensus: { available: false, status: "not_requested" },
    };
    if (similar) out.similar = similar;
    if (opts.includeFingerprints) out.fingerprints = await _projectFingerprints(ctid, opts);
    // Addresses this record gave up to a protected site's owner (strip rule:
    // the key is present only when there is one).
    // Advisory: a failure here never breaks the record itself.
    let released = [];
    try { released = urlTakeovers.releasedBy(ctid); } catch (e) { log.warn?.(`released_urls for ${ctid}: ${e.message}`); }
    if (released.length) out.released_urls = released;
    // Registered again (strip rule, advisory): the earlier record by someone
    // else that this one matches exactly, or the later copies by others when
    // this record came first.
    try {
      const again = registeredAgain.forRecord(rec);
      if (again.earlier) out.registered_first = _againCard(again.earlier);
      if (again.later.length) out.registered_again = again.later.slice(0, 20).map(_againCard);
      if (again.later.length > 20) out.registered_again_total = again.later.length;
    } catch (e) { log.warn?.(`registered_again for ${ctid}: ${e.message}`); }
    return out;
  }

  function _againCard(r) {
    const id = dag.getIdentity(r.author_tip_id);
    return {
      ctid: r.ctid, author_tip_id: r.author_tip_id, signer_tip_id: r.signer_tip_id || r.author_tip_id,
      author_name: (id && id.creator_name) || null,
      origin_code: r.origin_code, registered_at: r.registered_at,
    };
  }

  /** Live records with exactly this normalized content, oldest first, so a
   *  client can warn before signing ("already registered by ... on ...").
   *  Replies are left out (identical short replies under one post are
   *  ordinary). One indexed lookup; the hash only comes from having the
   *  content itself. */
  function matchesByHash(hash) {
    if (typeof hash !== "string" || !/^[0-9a-f]{64}$/.test(hash)) {
      throw schemaError(400, "hash must be a 64-character hex content_hash", "invalid_hash");
    }
    if (isNeverACopy(hash)) return { content_hash: hash, total: 0, matches: [] };
    const rows = (dag.getContentByHash(hash) || [])
      .filter(r => r.status !== CONTENT_STATUS.RETRACTED && !r.parent_url)
      .sort((a, b) => (a.registered_at - b.registered_at) || String(a.ctid).localeCompare(String(b.ctid)));
    return { content_hash: hash, total: rows.length, matches: rows.slice(0, 10).map(_againCard) };
  }

  // Who signed the record: the identity that can retract it and carries its
  // penalties. Same as author_tip_id except for org posts with a byline.
  function _publisherOf(rec) {
    const tipId = rec.signer_tip_id || rec.author_tip_id;
    const id = dag.getIdentity(tipId);
    return {
      tip_id: tipId,
      name: id ? (id.creator_name || null) : null,
      tip_id_type: id ? (id.tip_id_type || TIP_ID_TYPES.PERSONAL) : null,
      org_id_basis: orgIdBasisOf(id),
    };
  }

  // authors[] with names and the relationship to the signer, so a page can
  // show "published by X, written by Y" from one call. relationship:
  // signer | member (active on the signer org's roster now) | listed.
  function _resolveAuthors(rec) {
    const signerTipId = rec.signer_tip_id || rec.author_tip_id;
    const signer = dag.getIdentity(signerTipId);
    const signerIsOrg = (signer?.tip_id_type || TIP_ID_TYPES.PERSONAL) === TIP_ID_TYPES.ORGANIZATION;
    return (Array.isArray(rec.authors) ? rec.authors : []).map((a) => {
      const id = dag.getIdentity(a.tip_id);
      const sc = id ? scoring.getScore(a.tip_id) : null;
      let relationship = "listed";
      let membership = null;
      if (a.tip_id === signerTipId) relationship = "signer";
      else if (signerIsOrg && (membership = roster.activeMembership(dag, signerTipId, a.tip_id))) relationship = "member";
      return {
        tip_id: a.tip_id,
        name: id ? (id.creator_name || null) : null,
        tip_id_type: a.tip_id_type || (id ? id.tip_id_type : null) || TIP_ID_TYPES.PERSONAL,
        role: a.role || null,
        extra_roles: Array.isArray(a.extra_roles) ? a.extra_roles : [],
        // Roster role on the signer org (editor, author, ...) when the author is an active member.
        member_role: membership ? membership.role : null,
        member_roles: membership ? roster.rolesOf(membership) : [],
        tier: sc ? sc.tier.name : null,
        revoked: dag.isRevoked(a.tip_id),
        org_id_basis: orgIdBasisOf(id),
        relationship,
      };
    });
  }

  // Slim, read-only projection for the Open Graph card renderer. Reuses
  // the same DAG read + label/score derivation as resolve(), but returns
  // only the fields the OG card needs. Kept separate from resolve() so the
  // browser-extension contract on GET /v1/content/:ctid is never affected.
  function resolveForOg(ctid) {
    const rec = dag.getContent(ctid);
    if (!rec) throw schemaError(404, "Content record not found", "content_not_found");
    const author = dag.getIdentity(rec.author_tip_id);
    const sc = scoring.getScore(rec.author_tip_id);
    const registeredUrl =
      rec.registered_url ||
      (Array.isArray(rec.registered_urls) && rec.registered_urls.length > 0
        ? rec.registered_urls[0]
        : null);
    return {
      ctid: rec.ctid,
      origin_code: rec.origin_code,
      origin_label: ORIGIN_LABELS[rec.origin_code] || rec.origin_code,
      status: rec.status,
      title: (rec.extras && typeof rec.extras === "object" && rec.extras.title) || null,
      author_name: (author && author.creator_name) || null,
      author_tip_id: rec.author_tip_id,
      author_score: sc.score,
      author_tier: sc.tier.label,
      registered_url: registeredUrl,
      created_at: rec.registered_at || null,
    };
  }

  /**
   * Latest prescan-review row + counts for this ctid. content.status
   * already covers REGISTERED / PENDING_REVIEW / DISPUTED / VERIFIED /
   * RETRACTED — this surfaces the orthogonal "did a reviewer engage,
   * and what did they decide?" signal so clients can render
   * vindication ("cleared after review") vs. self-correct vs. accepted
   * privately without recomputing from raw txs.
   *
   * Returns { total, latest: { ... } | null } — `latest` is null when
   * no review has ever existed for the ctid.
   */
  // Lift the per-author revocation record into a read-time descriptor
  // for content consumers. Returns null when the author is not revoked.
  // reason_code / evidence_hash live on the source REVOKE_* tx (kept off
  // the canonical revocations row to avoid expanding state_merkle_root),
  // so we join through tx_id to surface them.
  function _buildAuthorRevocation(revocation) {
    if (!revocation) return null;
    const srcTx = revocation.tx_id ? dag.getTx(revocation.tx_id) : null;
    const d = srcTx && srcTx.data ? srcTx.data : {};
    return {
      tx_type: revocation.tx_type,
      reason_code: d.reason_code || null,
      evidence_hash: d.evidence_hash || null,
      issuing_vp_id: d.issuing_vp_id || null,
      revoked_at: revocation.timestamp,
      tx_id: revocation.tx_id,
    };
  }

  function _projectReviewHistory(ctid) {
    const reviews = typeof dag.getPrescanReviewsByCtid === "function"
      ? dag.getPrescanReviewsByCtid(ctid)
      : [];
    if (!reviews || reviews.length === 0) {
      return { total: 0, latest: null };
    }
    // getPrescanReviewsByCtid is sorted DESC by triggered_at_round.
    const r = reviews[0];
    return {
      total: reviews.length,
      latest: {
        review_id: r.review_id,
        state: r.state,
        assigned_reviewer: r.assigned_reviewer,
        triggered_at_round: r.triggered_at_round,
        decided_at_round: r.decided_at_round,
        confirmed_at_round: r.confirmed_at_round,
        confirmed_at_ms: r.confirmed_at_ms,
        decision_note: r.decision_note,
        suggested_origin: r.suggested_origin,
      },
    };
  }

  // Surface "appeal pending" as a separate signal from content.status so
  // the FE can render a Stage-3-in-progress badge without us mutating the
  // canonical status away from what Stage-2 already bound. True when an
  // APPEAL_FILED tx exists for this ctid without a matching APPEAL_RESULT.
  function _isAppealPending(ctid) {
    const filed = dag.getTxsByTypeAndCtid(TX_TYPES.APPEAL_FILED, ctid);
    if (!filed || filed.length === 0) return false;
    const resolved = dag.getTxsByTypeAndCtid(TX_TYPES.APPEAL_RESULT, ctid);
    return filed.length > resolved.length;
  }

  function verify(ctid, body) {
    validate(body, { verifier_tip_id: { required: true }, signature: { required: true } });
    const { verifier_tip_id, verdict, signature } = body;

    // Stateful pre-conditions — same predicate as commit-handler.
    const { valid, error } = rules.canVerify(dag, { ctid, verifier_tip_id }, { now: nowMs() });
    if (!valid) throw schemaError(error.status, error.message, error.code, error.details);
    const rec = dag.getContent(ctid);
    const verifier = dag.getIdentity(verifier_tip_id);

    // Bind the signature to the specific ctid being acted on. The
    // ctid lives in the URL; we inject it into the body before
    // verification so a captured signature can't be replayed against
    // a different ctid owned by the same verifier.
    const VERIFY_FIELDS = ["verifier_tip_id", "ctid", "verdict"];
    const verifyPayload = { ...body, ctid };
    if (!verifyBodySignature(verifyPayload, signature, verifier.public_key, VERIFY_FIELDS)) {
      throw schemaError(403, "Verifier signature verification failed", "signature_invalid");
    }

    // Caps — UTC day/month boundaries (operational, not chain-canonical).
    // Direct ms arithmetic avoids the JS Date constructor (timestamp policy:
    // production code routes through shared/time.js helpers only). Month
    // start derives from `toIso(now).slice(8,10)` (day-of-month "DD") so
    // variable month lengths and leap years are correct without a Date()
    // constructor call.
    const allVerifyTxs = dag.getTxsByType(TX_TYPES.CONTENT_VERIFIED);
    const authorTipId = rec.author_tip_id;
    const MS_PER_DAY = 86_400_000;
    const now = nowMs();
    const dayStart = now - (now % MS_PER_DAY);
    const dayOfMonth = Number(toIso(now).slice(8, 10));
    const monthStart = dayStart - (dayOfMonth - 1) * MS_PER_DAY;

    const contentDeltaSum = allVerifyTxs.filter(t => t.data?.ctid === ctid).reduce((s, t) => s + (t.data?.weighted_delta || 0), 0);
    const dailyDeltaSum = allVerifyTxs.filter(t => t.data?.author_tip_id === authorTipId && t.timestamp >= dayStart).reduce((s, t) => s + (t.data?.weighted_delta || 0), 0);
    const monthlyDeltaSum = allVerifyTxs.filter(t => t.data?.author_tip_id === authorTipId && t.timestamp >= monthStart).reduce((s, t) => s + (t.data?.weighted_delta || 0), 0);

    const verifierScore = scoring.getScore(verifier_tip_id).score;
    let weightedDelta = verifierScore >= VERIFY_CAPS.HIGH_TRUST_MIN ? VERIFY_CAPS.HIGH_TRUST_DELTA : VERIFY_CAPS.BASE_DELTA;
    weightedDelta = Math.min(weightedDelta,
      Math.max(0, VERIFY_CAPS.PER_CONTENT - contentDeltaSum),
      Math.max(0, VERIFY_CAPS.PER_DAY - dailyDeltaSum),
      Math.max(0, VERIFY_CAPS.PER_MONTH - monthlyDeltaSum));

    const verifyTxTimestamp = nowMs();
    const verifyTxBody = {
      tx_type: TX_TYPES.CONTENT_VERIFIED, timestamp: verifyTxTimestamp,
      data: { ctid, verifier_tip_id, verdict: verdict || "ORIGIN_CONFIRMED", weighted_delta: weightedDelta, author_tip_id: authorTipId },
      signature,
    };
    const signedTx = withTxId(verifyTxBody, dag);
    const validation = validateTransaction(signedTx, dag, {});
    if (!validation.valid) throw schemaError(400, validation.errors, "tx_validation_failed");

    submitTx(signedTx);

    // Paired score-effect (single-channel rule): the CONTENT_VERIFIED tx
    // owns the verification record; this SCORE_UPDATE owns the score
    // delta. Submitted right after so they land in the same anchor commit.
    if (weightedDelta > 0 && authorTipId) {
      const scoreTx = scoring.buildScoreUpdateTx({
        tipId: authorTipId, delta: weightedDelta,
        reason: `Content verified (${ctid})`,
        ctid, relatedTxId: signedTx.tx_id,
        timestamp: verifyTxTimestamp,
        config,
      });
      submitTx(scoreTx);
    }

    return {
      success: true, delta_applied: weightedDelta,
      confirmation: "proposed",
      caps: {
        content: { used: contentDeltaSum + weightedDelta, max: VERIFY_CAPS.PER_CONTENT },
        daily: { used: dailyDeltaSum + weightedDelta, max: VERIFY_CAPS.PER_DAY },
        monthly: { used: monthlyDeltaSum + weightedDelta, max: VERIFY_CAPS.PER_MONTH },
      },
    };
  }

  function updateOrigin(ctid, body) {
    validate(body, { author_tip_id: { required: true }, new_origin_code: { required: true }, signature: { required: true } });
    const { author_tip_id, new_origin_code, signature } = body;

    // Stateful + time-window pre-conditions. Time-window uses nowMs()
    // at API call; commit-handler re-checks with cert.timestamp.
    const { valid, error } = rules.canUpdateOrigin(dag, { ctid, author_tip_id, new_origin_code }, { now: nowMs() });
    if (!valid) throw schemaError(error.status, error.message, error.code, error.details);
    const rec = dag.getContent(ctid);
    const author = dag.getIdentity(author_tip_id);

    // Bind the signature to the specific ctid being acted on (replay
    // protection — see verify() above for the same pattern).
    const UPDATE_FIELDS = ["author_tip_id", "ctid", "new_origin_code"];
    const updatePayload = { ...body, ctid };
    if (!verifyBodySignature(updatePayload, signature, author.public_key, UPDATE_FIELDS)) {
      throw schemaError(403, "Author signature verification failed", "signature_invalid");
    }

    const updateTx = withTxId({
      tx_type: TX_TYPES.UPDATE_ORIGIN, timestamp: nowMs(),
      data: { ctid, old_origin_code: rec.origin_code, new_origin_code, author_tip_id },
      signature,
    }, dag);
    submitTx(updateTx);

    log.info(`Origin update proposed: ${ctid} ${rec.origin_code} → ${new_origin_code} (by ${author_tip_id})`);
    return { success: true, ctid, old_origin_code: rec.origin_code, new_origin_code, tx_id: updateTx.tx_id, confirmation: "proposed" };
  }

  function updateRegisteredUrls(ctid, body) {
    validate(body, { author_tip_id: { required: true }, registered_urls: { required: true }, signature: { required: true } });
    contentRegisterSchema.validateRegisteredUrls(body.registered_urls);

    const updatedAt = nowMs();
    const before = dag.getContent(ctid);
    const plan = before ? rules.urlTakeoverPlan(dag, {
      signer_tip_id: body.author_tip_id, ctid, urls: body.registered_urls, at_ms: updatedAt,
      skip: new Set(Array.isArray(before.registered_urls) ? before.registered_urls : []),
    }) : { takeovers: [] };
    const urlTakeovers = plan.takeovers && plan.takeovers.length ? plan.takeovers : undefined;
    const { valid, error } = rules.canUpdateRegisteredUrls(dag, { ctid, author_tip_id: body.author_tip_id, registered_urls: body.registered_urls, at_ms: updatedAt, url_takeovers: urlTakeovers });
    if (!valid) throw schemaError(error.status, error.message, error.code, error.details);
    const author = dag.getIdentity(body.author_tip_id);

    // Bind the signature to the specific ctid being acted on (replay
    // protection, see updateOrigin above for the same pattern).
    const UPDATE_FIELDS = ["author_tip_id", "ctid", "registered_urls"];
    const updatePayload = { ...body, ctid };
    if (!verifyBodySignature(updatePayload, body.signature, author.public_key, UPDATE_FIELDS)) {
      throw schemaError(403, "Author signature verification failed", "signature_invalid");
    }

    // Only URLs new to this record count as new pages. Stays synchronous
    // (and throws synchronously) unless a protected site's page needs
    // counting; the route awaits either.
    const had = new Set(Array.isArray(dag.getContent(ctid)?.registered_urls) ? dag.getContent(ctid).registered_urls : []);
    const fresh = body.registered_urls.filter(u => !had.has(u));
    const finish = () => {
      const updateTx = withTxId({
        tx_type: TX_TYPES.UPDATE_REGISTERED_URLS, timestamp: updatedAt,
        data: { ctid, registered_urls: body.registered_urls, author_tip_id: body.author_tip_id,
          ...(urlTakeovers ? { url_takeovers: urlTakeovers } : {}) },
        signature: body.signature,
      }, dag);
      submitTx(updateTx);

      log.info(`Registered URLs update proposed: ${ctid} (${body.registered_urls.length} urls, by ${body.author_tip_id})`);
      return { success: true, ctid, registered_urls: body.registered_urls, tx_id: updateTx.tx_id, confirmation: "proposed" };
    };
    const needsCount = websitePages && websitePages.enabled
      && fresh.some(u => rules.siteOwnerOf(dag, u, updatedAt));
    return needsCount
      ? _reserveWebsitePages(fresh, body.author_tip_id, updatedAt, ctid).then(finish)
      : finish();
  }

  function retract(ctid, body) {
    validate(body, { author_tip_id: { required: true }, signature: { required: true } });
    const { author_tip_id, signature } = body;

    const { valid, error } = rules.canRetract(dag, { ctid, author_tip_id });
    if (!valid) throw schemaError(error.status, error.message, error.code, error.details);
    const rec = dag.getContent(ctid);
    const author = dag.getIdentity(author_tip_id);

    // Bind the signature to the specific ctid being retracted (replay
    // protection — see verify() above for the same pattern).
    const retractPayload = { ...body, ctid };
    if (!verifyBodySignature(retractPayload, signature, author.public_key, ["author_tip_id", "ctid"])) {
      throw schemaError(403, "Author signature verification failed", "signature_invalid");
    }

    const retractTimestamp = nowMs();
    const retractTx = withTxId({
      tx_type: TX_TYPES.CONTENT_RETRACTED, timestamp: retractTimestamp,
      data: { ctid, author_tip_id, origin_code: rec.origin_code, pre_retract_status: rec.status },
      signature,
    }, dag);
    submitTx(retractTx);

    // Paired score-effect (single-channel rule): retraction record on
    // CONTENT_RETRACTED, score delta on SCORE_UPDATE. Submitted together
    // so they land in the same anchor commit.
    const scoreTx = scoring.buildScoreUpdateTx({
      tipId: author_tip_id, delta: SCORE_EVENTS.CONTENT_RETRACTION.delta,
      reason: `Content retracted (${ctid})`,
      ctid, relatedTxId: retractTx.tx_id,
      timestamp: retractTimestamp,
      config,
    });
    submitTx(scoreTx);

    log.info(`Content retraction proposed: ${ctid} by ${author_tip_id}`);
    return { success: true, ctid, penalty: SCORE_EVENTS.CONTENT_RETRACTION.delta, tx_id: retractTx.tx_id, confirmation: "proposed" };
  }

  /**
   * Lightweight poll endpoint backing GET /v1/content/:ctid/prescan_status.
   * Returns just the prescan verdict fields the client needs to render the
   * pending → completed transition, without paying the cost of the full
   * resolve() projection.
   *
   * - 404 when the content row doesn't exist
   * - { prescan_status: "pending" } until PRESCAN_COMPLETED applies
   * - full verdict shape once the row's prescan_status === "completed"
   */
  function getPrescanStatus(ctid) {
    const rec = dag.getContent(ctid);
    if (!rec) throw schemaError(404, "Content record not found", "content_not_found");

    const status = rec.prescan_status || "completed";
    if (status !== "completed") {
      return { ctid, prescan_status: status };
    }
    return {
      ctid,
      prescan_status: "completed",
      prescan_flagged: !!rec.prescan_flagged,
      prescan_probability: typeof rec.prescan_probability === "number" ? rec.prescan_probability : 0,
      prescan_tier: rec.prescan_tier || "low",
      prescan_completed_at: rec.prescan_completed_at ?? null,
      prescan_content_type: rec.prescan_content_type || null,
      prescan_overall_degraded: !!rec.prescan_overall_degraded,
    };
  }

  // Slim list row. Heavy fields (authors[], extras, media[]) stay out; clients
  // follow the ctid to resolve() for the full record.
  function _listRow(c) {
    const signer = c.signer_tip_id || c.author_tip_id;
    const publisher = signer !== c.author_tip_id || (Array.isArray(c.authors) && c.authors.length > 1)
      ? dag.getIdentity(signer) : null;
    return {
      ctid: c.ctid,
      author_tip_id: c.author_tip_id,
      signer_tip_id: signer,
      attribution_mode: c.attribution_mode || "self",
      publisher_name: publisher ? (publisher.creator_name || null) : null,
      origin_code: c.origin_code,
      status: c.status,
      prescan_status: c.prescan_status,
      prescan_tier: c.prescan_tier,
      media_count: Array.isArray(c.media) ? c.media.length : 0,
      registered_urls: Array.isArray(c.registered_urls) ? c.registered_urls : [],
      parent_url: c.parent_url || null,
      registered_at: c.registered_at,
      // 2.9.6: the public extras.title, so a list row can show what the post
      // is and a search hit on the title is visible. Capped for row size.
      title: c.extras && typeof c.extras === "object" && typeof c.extras.title === "string" && c.extras.title
        ? _clip(c.extras.title, LIST_TITLE_MAX) : null,
      // 2.9.3: an email (extras.email) has no link by design, so a list of
      // someone's records can label it and leave it out of "no link yet"
      // without fetching each record. The marker is already public.
      is_email: contentRegisterSchema.isEmailExtras(c.extras),
      origin_basis: _originBasis(c),
    };
  }

  function _originBasis(rec) {
    return contentRegisterSchema.isEmailExtras(rec.extras) ? ORIGIN_BASIS.SELF_DECLARED : ORIGIN_BASIS.OPEN_TO_REVIEW;
  }

  // Responses pointing at one parent. parent_url is an unverified assertion and
  // is never exclusivity-checked, so the read is gated: retracted/disputed rows
  // and sub-VERIFIED authors drop out, and the one-entry-per-author rule is the
  // real Sybil bound (flooding a parent buys an attacker nothing). Uncursored:
  // the ranking is score-ordered and deduped, capped at MAX_RESULTS.
  function _listByParentUrl(opts) {
    const rows = dag.listContent({ parentUrl: opts.parentUrl, limit: PARENT_URL_LOOKUP.SCAN_LIMIT });
    const best = new Map();
    for (const c of rows) {
      if (c.status === CONTENT_STATUS.RETRACTED || c.status === CONTENT_STATUS.DISPUTED) continue;
      const sc = scoring.getScore(c.author_tip_id);
      if (!PARENT_URL_LOOKUP.MIN_TIERS.includes(sc.tier.name)) continue;
      const prev = best.get(c.author_tip_id);
      if (prev && prev.registered_at <= c.registered_at) continue;
      best.set(c.author_tip_id, { ...c, author_score: sc.score });
    }
    const items = [...best.values()]
      .sort((a, b) => (b.author_score - a.author_score) || (a.registered_at - b.registered_at))
      .slice(0, PARENT_URL_LOOKUP.MAX_RESULTS)
      .map(c => ({ ..._listRow(c), author_score: c.author_score }));
    return { items, next_cursor: null };
  }

  // Explorer list: cursor-paginated, newest first.
  function list(query) {
    const opts = contentListSchema.validateRequest(query);
    if (opts.parentUrl) return _listByParentUrl(opts);
    const rows = dag.listContent(opts);
    const hasMore = rows.length > opts.limit;
    const page = hasMore ? rows.slice(0, opts.limit) : rows;
    const items = page.map(_listRow);
    const next_cursor = hasMore ? contentListSchema.encodeCursor(page[page.length - 1]) : null;
    // 2.9.6: `applied` tells a client this node filtered by kind, date and
    // search (an older node ignores the params). `summary` rides on the page
    // the client was fetching anyway, so My Content's counts cost no request.
    const out = { items, next_cursor, applied: { kind: opts.kind, from: opts.from, to: opts.to, q: opts.q } };
    if (opts.summary) out.summary = { ...dag.summarizeContent({ author: opts.author, tz: opts.tz }), tz: opts.tz };
    return out;
  }

  // GET /v1/content: with ?url=, also the page as its site's newest indexed snapshot holds it.
  async function listWithSitePage(query) {
    const out = list(query);
    if (query && query.url != null && query.url !== "") {
      const url = String(query.url);
      out.site_page = (await sitePages.pagesFor([url])).get(url);
    }
    return out;
  }

  // POST /v1/content/by-urls: each URL's records, rows and order as GET /v1/content?url=
  // gives them, from one store pass instead of one request per URL, and its snapshot page.
  async function listByUrls(body) {
    const { urls } = contentByUrlsSchema.validateRequest(body);
    const rows = dag.listContent({ urls, limit: CONTENT_BY_URLS.MAX_ROWS });
    if (rows.length > CONTENT_BY_URLS.MAX_ROWS) {
      throw schemaError(422, `These URLs have more than ${CONTENT_BY_URLS.MAX_ROWS} records; send fewer URLs`, "too_many_records");
    }
    const byUrl = new Map(urls.map((u) => [u, []]));
    for (const c of rows) {
      const row = _listRow(c);
      for (const u of new Set(c.registered_urls)) if (byUrl.has(u)) byUrl.get(u).push(row);
    }
    const pages = await sitePages.pagesFor(urls);
    return { results: urls.map((url) => ({ url, items: byUrl.get(url), site_page: pages.get(url) })) };
  }

  // Compact card for a perceptually-similar content item: just enough for the
  // FE to render a small content card (origin badge, byline, title, one media
  // ref for a thumbnail, registered date) plus the match score/modality.
  function _similarCard(match) {
    const rec = dag.getContent(match.ctid);
    if (!rec) return null;
    const author = dag.getIdentity(rec.author_tip_id);
    return {
      ctid: match.ctid,
      origin_code: rec.origin_code,
      origin_label: ORIGIN_LABELS[rec.origin_code] || rec.origin_code,
      author_tip_id: rec.author_tip_id,
      author_name: (author && author.creator_name) || null,
      title: (rec.extras && typeof rec.extras === "object" && rec.extras.title) || null,
      status: rec.status,
      registered_at: rec.registered_at,
      // First media ref so the FE can build a thumbnail URL
      // (GET /v1/content/:ctid/media/0); null/empty for text-only content.
      media: Array.isArray(rec.media) ? rec.media.slice(0, 1) : [],
      similarity: {
        ...match.metric, // raw per-modality figures; spread FIRST so the fields below always win
        score: Math.round(match.score * 1000) / 1000, // 0-1, comparable across modalities
        modality: match.modality,
        component_idx: match.component_idx,
      },
    };
  }

  // Perceptually-similar content for a ctid: the top-N near-duplicates by score,
  // each as a UI card. Advisory + off-DAG; single-node coverage for now (only
  // content this node has indexed). Returns { ctid, count, similar: [...] }.
  async function findSimilar(ctid, opts = {}) {
    if (!dag.getContent(ctid)) throw schemaError(404, "Content not found", "content_not_found");
    const requested = Number(opts.limit);
    const limit = Number.isFinite(requested) && requested > 0 ? Math.min(requested, 20) : 5;
    const matches = await findSimilarWithSites(dag, ctid, { limit });
    const similar = matches.content.map(_similarCard).filter(Boolean);
    const sites = await _siteCards(matches.sites, limit);
    return { ctid, count: similar.length, similar, sites };
  }

  // ── Public "is this content on the record?" lookup ──────────────────────
  // Read-only: nothing is written, indexed or logged. Exact answers come from
  // consensus state (the same on every node); near answers come from this
  // node's perceptual index, read through capped candidate queries.
  // Separate budgets so a flood of anonymous lookups never starves the portal,
  // and together they stay below the database pool (10) shared with writes.
  const _inFlight = { open: 0, trusted: 0 };
  const LOOKUP_MAX_IN_FLIGHT = {
    open: Math.max(1, Number(process.env.TIP_LOOKUP_MAX_IN_FLIGHT) || 3),
    trusted: Math.max(1, Number(process.env.TIP_LOOKUP_TRUSTED_MAX_IN_FLIGHT) || 4),
  };

  function _lookupCard(rec, match, similarity) {
    const author = dag.getIdentity(rec.author_tip_id);
    return {
      ctid: rec.ctid,
      match,
      origin_code: rec.origin_code,
      origin_label: ORIGIN_LABELS[rec.origin_code] || rec.origin_code,
      author_tip_id: rec.author_tip_id,
      author_name: (author && author.creator_name) || null,
      title: (rec.extras && typeof rec.extras === "object" && typeof rec.extras.title === "string") ? rec.extras.title.slice(0, 300) : null,
      status: rec.status,
      registered_at: rec.registered_at,
      media: Array.isArray(rec.media) ? rec.media.slice(0, 1).map((m) => ({ media_id: m.media_id, mime: m.mime })) : [],
      similarity,
    };
  }

  const _live = (rec) => rec && rec.status !== CONTENT_STATUS.RETRACTED;
  const _oldestFirst = (a, b) => (a.registered_at - b.registered_at) || String(a.ctid).localeCompare(String(b.ctid));

  function _exactFor(hash) {
    const out = new Map();
    for (const rec of dag.getContentByMediaId(hash) || []) {
      if (_live(rec)) out.set(rec.ctid, { rec, match: "file" });
    }
    // The whole record's hash: text alone, or every file plus the caption.
    // Identical short replies under one post are ordinary, so replies are left out.
    if (!isNeverACopy(hash)) {
      for (const rec of dag.getContentByHash(hash) || []) {
        if (_live(rec) && !rec.parent_url && !out.has(rec.ctid)) out.set(rec.ctid, { rec, match: "content" });
      }
    }
    return [...out.values()].sort((a, b) => _oldestFirst(a.rec, b.rec));
  }

  async function lookup(body, { trusted = false } = {}) {
    const { items, limit } = parseLookupRequest(body);
    const lane = trusted ? "trusted" : "open";
    if (_inFlight[lane] >= LOOKUP_MAX_IN_FLIGHT[lane]) {
      throw schemaError(503, "Too many lookups at once. Try again in a moment.", "lookup_busy");
    }
    _inFlight[lane]++;
    try {
      const out = [];
      for (let i = 0; i < items.length; i++) {
        const { exact, perceptual } = items[i];
        const exactHits = exact ? _exactFor(exact) : [];
        const seen = new Set(exactHits.map((h) => h.rec.ctid));
        const stats = { truncated: false };
        let near = [];
        if (perceptual) {
          try {
            // Ask for a few extra so retracted or uncommitted rows dropped below
            // still leave a full list.
            const hits = await matchFingerprintItems(dag, [{ perceptual }], {
              limit: limit + 5, bounds: { maxRows: LOOKUP.MAX_ROWS, stats, key32: true },
            });
            for (const hit of hits) {
              if (seen.has(hit.ctid)) continue;
              const rec = dag.getContent(hit.ctid);
              if (!_live(rec)) continue;
              seen.add(hit.ctid);
              near.push(_lookupCard(rec, "near", {
                ...hit.metric,
                score: Math.round(hit.score * 1000) / 1000,
                modality: hit.modality,
              }));
              if (near.length >= limit) break;
            }
          } catch (err) {
            log.warn(`content lookup: near match failed: ${err.message || err}`);
            near = [];
            stats.unavailable = true;
          }
        }
        const entry = {
          index: i,
          exact: exactHits.slice(0, limit).map((h) => _lookupCard(h.rec, h.match, { score: 1 })),
          exact_total: exactHits.length,
          near,
        };
        if (stats.truncated) entry.truncated = true;
        if (stats.unavailable) entry.near_unavailable = true;
        out.push(entry);
      }
      return { items: out };
    } finally {
      _inFlight[lane]--;
    }
  }

  // The record's publisher (signer, else author), for the lookup meter. One read.
  function ownerOf(ctid) {
    const rec = typeof ctid === "string" ? dag.getContent(ctid) : null;
    return rec ? (rec.signer_tip_id || rec.author_tip_id || null) : null;
  }

  return { register, resolve, resolveForOg, list, listWithSitePage, listByUrls, verify, updateOrigin, updateRegisteredUrls, retract, getPrescanStatus, findSimilar, matchesByHash, lookup, ownerOf };
}

module.exports = { createContentService };
