/**
 * @file @tip-protocol/node/src/validators/business-rules.js
 * @description Single source of truth for stateful pre-condition checks.
 *
 * Every business rule that depends on DAG state or time lives here.
 * Two callers, identical predicate:
 *
 *   API service (CheckTx role):
 *     const r = rules.canVerify(dag, args, { now: nowMs() });
 *     if (!r.valid) throw r.error;            // 4xx response
 *
 *   commit-handler (DeliverTx role):
 *     const r = rules.canVerify(dag, args, { now: tx.timestamp });
 *     if (!r.valid) { log.warn(r.error.message); drop; return; }
 *
 * `now` is the only difference between the two call sites:
 *   - API time uses local wall-clock (nowMs()) — fine for early
 *     rejection.
 *   - Commit time uses `tx.timestamp` (frozen in the signed payload; see
 *     _validateBusinessRules in commit-handler) so the accept/reject
 *     decision is identical on every node. Never read the local clock
 *     inside a rule.
 *
 * Each rule returns `{ valid: true }` on success or
 * `{ valid: false, error: { status, message } }` on failure. `status` is
 * the HTTP code the API service should bubble; commit-handler ignores it.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

// Lazy: consensus modules load after the validators in some entry points.
function _detActiveAtRound(r) { return require("../consensus/deterministic-commit").activeAtRound(r); }
function _detActivationRound() { return require("../consensus/deterministic-commit").activationRound(); }
function _rotationLead() { return require("../../../shared/protocol-constants").CONSENSUS.ROTATION_ACTIVATION_LEAD_ROUNDS; }

const {
  TX_TYPES, ORIGIN, CONTENT_STATUS, DISPUTE_REASON, PRESCAN_TIERS, PRESCAN_REVIEW_STATES,
  TIP_ID_TYPES, ADJUDICATION_PERSONAL_ONLY_ACTIVATION_MS, EMAIL_PRIVATE_ACTIVATION_MS, EMAIL_SEALS_REQUIRED_ACTIVATION_MS,
  SHARED_HOST_DOMAINS, ORG_MEMBER_STATUS,
} = require("../../../shared/constants");
const { DISPUTE, APPEAL, CONTENT_GRACE, REVIEWER } = require("../../../shared/protocol-constants");
const { computeQuorum } = require("../consensus/certificate");
const { isEmailExtras } = require("../schemas/content-register");
const { shake256 } = require("../../../shared/crypto");

// Consensus gate: must be IDENTICAL fleet-wide or nodes diverge. Env override
// exists to activate it on an isolated cluster before the mainnet date.
const _ADJUDICATION_GATE_MS = Number.isFinite(parseInt(process.env.TIP_ADJUDICATION_PERSONAL_ONLY_ACTIVATION_MS, 10))
  ? parseInt(process.env.TIP_ADJUDICATION_PERSONAL_ONLY_ACTIVATION_MS, 10)
  : ADJUDICATION_PERSONAL_ONLY_ACTIVATION_MS;

// Same gate rules as above.
const _EMAIL_PRIVATE_GATE_MS = Number.isFinite(parseInt(process.env.TIP_EMAIL_PRIVATE_ACTIVATION_MS, 10))
  ? parseInt(process.env.TIP_EMAIL_PRIVATE_ACTIVATION_MS, 10)
  : EMAIL_PRIVATE_ACTIVATION_MS;

function _emailPrivateOn(atMs) {
  return Number.isFinite(atMs) && atMs >= _EMAIL_PRIVATE_GATE_MS;
}

const _EMAIL_SEALS_GATE_MS = Number.isFinite(parseInt(process.env.TIP_EMAIL_SEALS_REQUIRED_ACTIVATION_MS, 10))
  ? parseInt(process.env.TIP_EMAIL_SEALS_REQUIRED_ACTIVATION_MS, 10)
  : EMAIL_SEALS_REQUIRED_ACTIVATION_MS;

// Subject and body that normalize to nothing hash to this, shared by every such email.
const EMPTY_TEXT_HASH = shake256("");
const SEAL_HEX = /^[0-9a-f]{64}$/;

// recipients may be absent when all is there: a Bcc-only email has no To or Cc.
function _missingEmailSeals(email) {
  const has = (k) => typeof email[k] === "string" && SEAL_HEX.test(email[k]);
  const missing = [];
  if (!has("from")) missing.push("from");
  if (!has("recipients") && !has("all")) missing.push("recipients or all");
  if (!has("attachments")) missing.push("attachments");
  return missing;
}

// Only an email's sender and recipients can see it, so from the activation no
// scan, review or verdict on it, by a person or a node, could mean anything. At
// commit `atMs` is max(tx.timestamp, cert time), so backdating cannot dodge it.
function isPrivateEmailRecord(rec, atMs) {
  return !!rec && _emailPrivateOn(atMs) && isEmailExtras(rec.extras);
}

function _emailDisputeRefusal(rec, atMs) {
  if (!isPrivateEmailRecord(rec, atMs)) return null;
  return fail(403, "An email record is private: its origin is the sender's own statement and cannot be disputed", "email_not_disputable");
}

// Adjudication (verify / dispute / review) is personal-only; see the constant.
// `atMs` is the frozen tx.timestamp so every node decides identically.
function _adjudicationBlocked(identity, atMs) {
  if (!Number.isFinite(atMs) || atMs < _ADJUDICATION_GATE_MS) return false;
  return (identity?.tip_id_type || TIP_ID_TYPES.PERSONAL) !== TIP_ID_TYPES.PERSONAL;
}

const ORIGIN_CODES = Object.keys(ORIGIN);

// Eligible (declared → claimed) transitions for origin_mismatch disputes.
// First three are penalty paths in score-effects.adjudicationDelta; AG→OH
// is the CONSERVATIVE_LABEL path in jury.js (no penalty, but content origin
// updates). Anything else (same-origin, MX, "downgrade" claims like AA→OH)
// has no verdict effect and would just burn jury cycles, so reject up-front.
const ELIGIBLE_ORIGIN_MISMATCHES = Object.freeze(new Set([
  "OH:AG", "OH:AA", "AA:AG", "AG:OH",
]));
const ELIGIBLE_ORIGIN_MISMATCH_LIST = "OH→AG, OH→AA, AA→AG, AG→OH";

function ok() {
  return { valid: true };
}

function fail(status, message, code, details) {
  const error = code ? { status, message, code } : { status, message };
  if (details) error.details = details;
  return { valid: false, error };
}

// ─── Identity / VP ─────────────────────────────────────────────────────────

function canRegisterIdentity(dag, { tip_id, dedup_hash, vp_id }) {
  const vp = dag.getVP && dag.getVP(vp_id);
  if (!vp || vp.status !== "active") {
    return fail(403, "Verification provider not found or suspended");
  }
  if (dedup_hash && dag.hasDedupHash(dedup_hash)) {
    return fail(409, "Identity already registered. Each human may hold exactly one TIP-ID.");
  }
  if (tip_id && dag.getIdentity && dag.getIdentity(tip_id)) {
    return fail(409, `TIP-ID ${tip_id} already registered`);
  }
  return ok();
}

function canRegisterVp(dag, { vp_id }) {
  if (vp_id && dag.getVP && dag.getVP(vp_id)) {
    return fail(409, `Verification provider ${vp_id} already registered`);
  }
  return ok();
}

function canRegisterNode(dag, { node_id }) {
  if (node_id && dag.getNode && dag.getNode(node_id)) {
    return fail(409, `Node ${node_id} already registered`);
  }
  return ok();
}

// ─── Content ───────────────────────────────────────────────────────────────

// GitHub repo-URL ownership (Phase 1 , personal repos). The first path
// segment of a github.com URL is the repo owner; the signer must hold an
// ACTIVE github platform link whose handle matches it case-insensitively.
// platform_links is canonical state, so the rule is deterministic at both
// call sites (API request time + consensus commit time). Org-owned repos
// have no matching user handle and are rejected here by design (Phase 2).
// Superset rule: this set must cover EVERY host spelling clients collapse
// to the same repo identity , the extension's matcher strips m./mobile.
// prefixes, so those spellings must be gated here too.
const GITHUB_GATED_HOSTS = new Set([
  "github.com", "www.github.com", "m.github.com", "mobile.github.com",
]);

function _githubRepoOwner(rawUrl) {
  let u;
  try { u = new URL(rawUrl); } catch { return null; }
  // Strip a single trailing dot: "github.com." is the same FQDN to browsers
  // but would otherwise miss the Set lookup and escape the gate. WHATWG URL
  // hostnames are already lowercased, so no toLowerCase() needed.
  const host = u.hostname.replace(/\.$/, "");
  if (!GITHUB_GATED_HOSTS.has(host)) return null;
  const seg = u.pathname.split("/").filter(Boolean);
  return seg.length > 0 ? seg[0] : "";
}

// ─── Website protection ─────────────────────────────────────────────────────
//
// A live domain binding protects that site's pages: only the owner (or an
// active member of an owning organization) may register or add a URL on it.
// Activation lives in website-gate.js (shared with the domain schemas).
// `atMs` is the frozen tx.timestamp at commit time and the same value the
// API stamps on the tx.
const { websiteProtectionOn, takeoverOn } = require("./website-gate");
const _SHARED_HOSTS = new Set(SHARED_HOST_DOMAINS);

// "www.Example.com." and "example.com" are the same site.
function siteKey(host) {
  return String(host || "").toLowerCase().replace(/\.+$/, "").replace(/^www\./, "");
}

function _bindingLive(b, atMs) {
  if (!b || b.binding_state !== "verified") return false;
  return !Number.isFinite(b.expires_at) || atMs <= b.expires_at;
}

// The live binding for a site (either spelling), or null.
function liveBindingFor(dag, host, atMs) {
  if (typeof dag.getDomainBinding !== "function") return null;
  const key = siteKey(host);
  if (!key || _SHARED_HOSTS.has(key)) return null;
  for (const d of [key, "www." + key]) {
    const b = dag.getDomainBinding(d);
    if (_bindingLive(b, atMs)) return b;
  }
  return null;
}

// The sites a TIP-ID protects right now (live bindings, www. and the apex
// as one), oldest claim first. Plans count websites in this order, so a
// downgrade keeps the oldest sites protected.
function liveSitesOf(dag, tipId, atMs) {
  if (typeof dag.getDomainBindingsByTipId !== "function") return [];
  const seen = new Map();
  for (const b of dag.getDomainBindingsByTipId(tipId)) {
    if (!_bindingLive(b, atMs)) continue;
    const k = siteKey(b.domain);
    if (_SHARED_HOSTS.has(k)) continue;
    if (!seen.has(k) || (b.claimed_at || 0) < seen.get(k)) seen.set(k, b.claimed_at || 0);
  }
  return [...seen.entries()].sort((a, b) => a[1] - b[1] || (a[0] < b[0] ? -1 : 1)).map(([k]) => k);
}

// Who owns the site this URL is on, while protection applies; else null.
function siteOwnerOf(dag, url, atMs) {
  if (!websiteProtectionOn(atMs) || typeof url !== "string") return null;
  let host;
  try { host = new URL(url).hostname; } catch { return null; }
  const b = liveBindingFor(dag, host, atMs);
  return b ? { domain: b.domain, tip_id: b.tip_id } : null;
}

// The owner itself, or an active member of the owning organization.
function mayPublishOn(dag, owner, signerTipId) {
  if (owner.tip_id === signerTipId) return true;
  if (typeof dag.getOrgMembersByOrg !== "function") return false;
  return dag.getOrgMembersByOrg(owner.tip_id)
    .some(m => m.member_tip_id === signerTipId && m.status === ORG_MEMBER_STATUS.ACTIVE);
}

function _protectedUrlFail(dag, urls, signerTipId, atMs, skip) {
  if (!Array.isArray(urls)) return null;
  for (const u of urls) {
    if (typeof u !== "string" || !u || (skip && skip.has(u))) continue;
    const owner = siteOwnerOf(dag, u, atMs);
    if (owner && !mayPublishOn(dag, owner, signerTipId)) {
      return fail(
        403,
        `${owner.domain} is a protected website. Only its owner can register its pages: ${u}`,
        "domain_protected",
        { url: u, domain: owner.domain },
      );
    }
  }
  return null;
}

// ─── Owner takeover ──────────────────────────────────────────────────────────
//
// URL exclusivity is first-wins, except that from the takeover activation the
// owner of a live-protected site (or an active member of an owning org) wins a
// page of that site back from a record by anyone else. The plan is computed
// from committed state only (a pending claim is never taken over) and must
// match the tx's declared `url_takeovers` exactly, so a submitting node can
// neither invent a takeover nor leave one out.
//
// Returns { fail } when a url is taken and cannot be won back, else
// { takeovers: [{ url, ctid, tip_id }] } in the tx's url order.
function _claimantOf(c) { return c.signer_tip_id || c.author_tip_id; }

function urlTakeoverPlan(dag, { signer_tip_id, ctid, urls, at_ms, skip }) {
  const takeovers = [];
  if (!Array.isArray(urls) || typeof dag.listContent !== "function") return { takeovers };
  for (const u of urls) {
    if (typeof u !== "string" || !u || (skip && skip.has(u))) continue;
    const live = dag.listContent({ url: u, limit: 100 })
      .filter(c => c.ctid !== ctid && c.status !== CONTENT_STATUS.RETRACTED);
    if (!live.length) continue;
    const owner = takeoverOn(at_ms) ? siteOwnerOf(dag, u, at_ms) : null;
    for (const c of live) {
      const holder = _claimantOf(c);
      const winnable = owner && mayPublishOn(dag, owner, signer_tip_id) && !mayPublishOn(dag, owner, holder);
      if (!winnable) {
        return {
          fail: fail(
            409,
            `URL already registered to existing content (CTID: ${c.ctid}): ${u}`,
            "url_already_registered",
            { url: u, conflict_ctid: c.ctid },
          ),
        };
      }
      takeovers.push({ url: u, ctid: c.ctid, tip_id: holder });
    }
  }
  return { takeovers };
}

// Order-insensitive: stores may list claimants in different orders, and the
// decision must not depend on it (identical on every node).
function _sameTakeovers(a, b) {
  const norm = (x) => JSON.stringify((Array.isArray(x) ? x : [])
    .map(t => [String(t && t.url), String(t && t.ctid), String(t && t.tip_id)])
    .sort((p, q) => (p[0] + "\n" + p[1] < q[0] + "\n" + q[1] ? -1 : p[0] + "\n" + p[1] > q[0] + "\n" + q[1] ? 1 : 0)));
  return norm(a) === norm(b);
}

function _checkTakeovers(plan, declared, at_ms) {
  // Before the activation the field means nothing: it is not signed, old
  // nodes ignore it, and so must this one, or a peer attaching a bogus list
  // to an ordinary registration would split old and new nodes.
  if (!takeoverOn(at_ms)) declared = undefined;
  if (plan.fail) return plan.fail;
  if (declared === undefined && !plan.takeovers.length) return null;
  if (!_sameTakeovers(plan.takeovers, declared)) {
    return fail(409, "url_takeovers does not match the addresses this registration takes over", "url_takeovers_mismatch");
  }
  return null;
}

function canRegisterContent(dag, { signer_tip_id, ctid, origin_code, registered_urls, at_ms, url_takeovers, extras, parent_url, content_hash }) {
  if (!ORIGIN_CODES.includes(origin_code)) {
    return fail(400, `Invalid origin_code. Must be one of: ${ORIGIN_CODES.join(", ")}`);
  }
  const signer = dag.getIdentity(signer_tip_id);
  if (!signer) return fail(404, "Signer TIP-ID not found");
  if (dag.isRevoked(signer_tip_id)) return fail(403, "Signer TIP-ID is revoked");
  if (ctid && dag.getContent(ctid)) {
    return fail(409, `Content already registered with this origin code (CTID: ${ctid})`);
  }
  // Otherwise any post could skip the AI scan by calling itself an email.
  if (_emailPrivateOn(at_ms) && isEmailExtras(extras)
    && ((Array.isArray(registered_urls) && registered_urls.length > 0) || parent_url)) {
    return fail(400, "An email registration is private and cannot carry registered_urls or parent_url", "email_no_links");
  }
  if (isEmailExtras(extras) && Number.isFinite(at_ms) && at_ms >= _EMAIL_SEALS_GATE_MS) {
    const missing = _missingEmailSeals(extras.email);
    if (missing.length) {
      return fail(400, `An email registration must seal ${missing.join(", ")}`, "email_seals_required", { missing });
    }
    if (content_hash === EMPTY_TEXT_HASH) return fail(400, "An email registration needs a subject or a body", "email_empty");
  }
  // URL exclusivity — a published URL binds to exactly ONE CTID, first
  // wins. Same dual-call-site enforcement as the ctid dedup above (API
  // request time in content-service + commit time in commit-handler), so
  // a duplicate that races past the API check is still dropped at commit.
  // Exact-string element match via listContent({url}): MemoryStore uses
  // Array.includes, SQLiteStore matches the JSON-quoted element, and
  // KnexAdapter delegates to its in-memory mirror — identical semantics
  // across all three stores, which commit-time enforcement requires.
  // The registration's URLs are part of the signed payload, so the value
  // checked here is exactly what the signer attested to.
  // Owner takeover (see urlTakeoverPlan) is the only exception to
  // first-wins, and only for the protected site's own owner or team.
  const excl = _checkTakeovers(
    urlTakeoverPlan(dag, { signer_tip_id, ctid, urls: registered_urls, at_ms }), url_takeovers, at_ms);
  if (excl) return excl;
  // Website protection: a page on someone else's verified site is theirs to
  // register. After URL exclusivity, so a duplicate still reports as one.
  const prot = _protectedUrlFail(dag, registered_urls, signer_tip_id, at_ms);
  if (prot) return prot;
  // GitHub repo ownership gate , see _githubRepoOwner above. Runs after URL
  // exclusivity so a duplicate-URL 409 still wins over the ownership check.
  if (Array.isArray(registered_urls) && typeof dag.getPlatformLinksByTipId === "function") {
    let ghHandle;
    for (const u of registered_urls) {
      if (typeof u !== "string" || !u) continue;
      const owner = _githubRepoOwner(u);
      if (owner === null) continue; // not a gated github.com URL
      if (ghHandle === undefined) {
        const links = dag.getPlatformLinksByTipId(signer_tip_id) || [];
        const gh = links.find(l => l.platform === "github" && l.status === "active");
        ghHandle = (gh && typeof gh.handle === "string") ? gh.handle.toLowerCase() : null;
      }
      if (!owner || ghHandle === null || ghHandle !== owner.toLowerCase()) {
        return fail(
          403,
          `GitHub repo owner "${owner}" does not match the signer's linked GitHub account`,
          "github_repo_not_owned",
        );
      }
    }
  }
  return ok();
}

function canVerify(dag, { ctid, verifier_tip_id }, { now, gateAt } = {}) {
  const rec = dag.getContent(ctid);
  if (!rec) return fail(404, "Content record not found");
  if (isPrivateEmailRecord(rec, gateAt ?? now)) {
    return fail(403, "An email record is private: there is nothing public to verify", "email_not_verifiable");
  }

  const verifier = dag.getIdentity(verifier_tip_id);
  if (!verifier) return fail(404, "Verifier TIP-ID not found");
  if (_adjudicationBlocked(verifier, now)) {
    return fail(403, "Organizations cannot verify content", "adjudication_personal_only");
  }
  if (dag.isRevoked(verifier_tip_id)) return fail(403, "Verifier TIP-ID is revoked");
  if (verifier_tip_id === rec.author_tip_id) return fail(403, "Cannot verify your own content");
  if (dag.isRevoked(rec.author_tip_id)) return fail(403, "Content author has been revoked — verification not allowed");
  if (rec.status === CONTENT_STATUS.RETRACTED) return fail(403, "Content has been retracted by the author — verification not allowed");
  if (rec.status === CONTENT_STATUS.DISPUTED) return fail(403, "Content is under dispute — verification blocked until resolved");
  if (rec.status === CONTENT_STATUS.PENDING_REVIEW) return fail(403, "Content is pending review — verification blocked until 24-hour grace period ends");
  if (dag.hasVerification(ctid, verifier_tip_id)) return fail(409, "You have already verified this content");

  return ok();
}

function canUpdateOrigin(dag, { ctid, author_tip_id, new_origin_code }, { now }) {
  const rec = dag.getContent(ctid);
  if (!rec) return fail(404, "Content record not found");
  if (author_tip_id !== rec.author_tip_id) return fail(403, "Only the content author can update the origin code");
  // PENDING_PRESCAN is allowed: while the worker hasn't returned a
  // verdict, there's no flag to defend against — let the creator
  // freely change the origin (PRESCAN_COMPLETED will classify against
  // whatever origin is recorded when it lands).
  if (rec.status !== CONTENT_STATUS.REGISTERED
    && rec.status !== CONTENT_STATUS.PENDING_REVIEW
    && rec.status !== CONTENT_STATUS.PENDING_PRESCAN) {
    return fail(403, `Cannot update origin — content status is '${rec.status}'`);
  }
  if (!ORIGIN_CODES.includes(new_origin_code)) {
    return fail(400, `Invalid origin_code. Must be one of: ${ORIGIN_CODES.join(", ")}`);
  }
  const existingUpdates = dag.getTxsByTypeAndCtid(TX_TYPES.UPDATE_ORIGIN, ctid);
  if (existingUpdates.length > 0) return fail(409, "Origin has already been updated once — no further changes allowed");

  // Grace branches (Phase 2 design):
  //   (a) Open review in 'confirmed': creator has the 24h
  //       accept-private window from confirmed_at_ms. The
  //       /reviews/:id/accept-correction endpoint runs through here;
  //       commit-handler.UPDATE_ORIGIN apply flips the review to
  //       CLOSED_ACCEPTED_PRIVATE. Direct UPDATE_ORIGIN calls land
  //       here too — they go through the accept-correction batch
  //       at commit time.
  //   (b) Open review in 'triggered': REJECTED. The 48h pre-review
  //       window was the creator's chance to self-correct; once the
  //       reviewer is engaged, the case is in their hands and the
  //       creator must wait for the DISMISS / CONFIRM call. Letting
  //       the creator bail out mid-review wastes reviewer effort and
  //       lets a savvy creator dodge an unfavourable reviewer
  //       assignment by abandoning at h=49 for free. Retract still
  //       works at this stage (it's withdrawal, not a same-content
  //       fix) — see canRetract, which doesn't gate on review state.
  //   (c) No open review: HIGH/CRITICAL + override gets the 48h
  //       flagged window; everything else gets the 24h unflagged.
  const openReview = typeof dag.getOpenPrescanReviewByCtid === "function"
    ? dag.getOpenPrescanReviewByCtid(ctid)
    : null;
  if (openReview && openReview.state === PRESCAN_REVIEW_STATES.CONFIRMED) {
    if (!openReview.confirmed_at_ms) {
      return fail(500, "Open review is in 'confirmed' state but missing confirmed_at_ms");
    }
    if (now - openReview.confirmed_at_ms > REVIEWER.CREATOR_DECISION_WINDOW_MS) {
      return fail(403, "24-hour creator decision window has expired");
    }
  } else if (openReview && openReview.state === PRESCAN_REVIEW_STATES.TRIGGERED) {
    return fail(
      403,
      "Cannot update origin while a reviewer is evaluating this content. Wait for the reviewer's decision.",
    );
  } else {
    // Async-prescan: while the worker hasn't returned a verdict, allow
    // updates freely — there's no flag to defend against, and
    // PRESCAN_COMPLETED will classify against whatever origin is in
    // place when it eventually lands.
    const prescanCompleted = (rec.prescan_status || "completed") === "completed";
    if (prescanCompleted && Number.isFinite(rec.prescan_completed_at)) {
      // Strict anchor: require prescan_completed_at. If status says
      // completed but completed_at is missing, the row is either a
      // legacy pre-async write or a data bug — either way, don't infer
      // the grace clock from registered_at (which can be much older
      // than when the creator saw the verdict).
      const isFlaggedWithOverride =
        (rec.prescan_tier === PRESCAN_TIERS.HIGH || rec.prescan_tier === PRESCAN_TIERS.CRITICAL)
        && !!rec.override
        && !rec.prescan_overall_degraded;
      const graceMs = isFlaggedWithOverride
        ? CONTENT_GRACE.FLAGGED_MS
        : CONTENT_GRACE.UNFLAGGED_MS;
      if (now - rec.prescan_completed_at > graceMs) {
        const hours = Math.round(graceMs / (60 * 60 * 1000));
        return fail(403, `${hours}-hour grace period has expired.`);
      }
    }
  }

  const author = dag.getIdentity(author_tip_id);
  if (!author) return fail(404, "Author identity not found");
  if (dag.isRevoked(author_tip_id)) return fail(403, "Author TIP-ID is revoked");

  return ok();
}

// Statuses whose URLs the owner may still edit. Exported so the content
// projection's `can_update_urls` flag cannot drift from the rule enforced here.
const UPDATE_URLS_ALLOWED_STATUSES = Object.freeze([
  CONTENT_STATUS.REGISTERED,
  CONTENT_STATUS.PENDING_REVIEW,
  CONTENT_STATUS.PENDING_PRESCAN,
  CONTENT_STATUS.VERIFIED,
]);

function canUpdateRegisteredUrls(dag, { ctid, author_tip_id, registered_urls, at_ms, url_takeovers }) {
  // The update endpoint exists to SET published URLs, so an empty array is a
  // no-op with no legitimate use. Enforced here (not in the shared
  // validateRegisteredUrls, which stays 0-16 for REGISTER_CONTENT) so it
  // rejects deterministically at both API time and commit time.
  if (!Array.isArray(registered_urls) || registered_urls.length < 1) {
    return fail(400, "at least one registered URL is required", "registered_urls_required");
  }
  const rec = dag.getContent(ctid);
  if (!rec) return fail(404, "Content record not found");
  if (isPrivateEmailRecord(rec, at_ms)) {
    return fail(403, "An email record is private and cannot carry registered URLs", "email_no_links");
  }
  if (author_tip_id !== rec.author_tip_id) return fail(403, "Only the content author can update registered URLs");
  if (!UPDATE_URLS_ALLOWED_STATUSES.includes(rec.status)) {
    return fail(403, `Cannot update registered URLs: content status is '${rec.status}'`);
  }
  // URL exclusivity, same predicate + dual call sites as canRegisterContent.
  // Only urls NEW to this ctid are checked, so re-declaring your own is valid;
  // a retracted claimant releases its url.
  const owned = new Set(Array.isArray(rec.registered_urls) ? rec.registered_urls : []);
  const excl = _checkTakeovers(
    urlTakeoverPlan(dag, { signer_tip_id: author_tip_id, ctid, urls: registered_urls, at_ms, skip: owned }), url_takeovers, at_ms);
  if (excl) return excl;
  // Website protection, new URLs only: adding a page of someone else's
  // protected site later is the same claim as registering it.
  const prot = _protectedUrlFail(dag, registered_urls, author_tip_id, at_ms, owned);
  if (prot) return prot;
  return ok();
}

function canRetract(dag, { ctid, author_tip_id }) {
  const rec = dag.getContent(ctid);
  if (!rec) return fail(404, "Content record not found");
  if (author_tip_id !== rec.author_tip_id) return fail(403, "Only the content author can retract");
  if (rec.status === CONTENT_STATUS.RETRACTED) return fail(409, "Content is already retracted");
  if (rec.status === CONTENT_STATUS.DISPUTED) return fail(403, "Cannot retract content that is under dispute");

  // Same lockout as canUpdateOrigin during open review: once the
  // reviewer is engaged the case is in their hands, and the creator
  // can't exit unilaterally — even via retract. RECUSED state is
  // not "open" here (getOpenPrescanReviewByCtid only matches
  // TRIGGERED + CONFIRMED), but the prescan-review-trigger re-fires
  // in the very next round after a RECUSED, so the creator never has
  // a meaningful "no reviewer assigned" window to act in.
  const openReview = typeof dag.getOpenPrescanReviewByCtid === "function"
    ? dag.getOpenPrescanReviewByCtid(ctid)
    : null;
  if (openReview) {
    return fail(
      403,
      "Cannot retract while a reviewer is evaluating this content. Wait for the reviewer's decision.",
    );
  }

  const author = dag.getIdentity(author_tip_id);
  if (!author) return fail(404, "Author identity not found");
  if (dag.isRevoked(author_tip_id)) return fail(403, "Author TIP-ID is revoked");

  return ok();
}

// ─── Dispute / Jury ────────────────────────────────────────────────────────

function canDispute(dag, scoring, { ctid, disputer_tip_id, evidence_hash, reason, claimed_origin }, { now, gateAt }) {
  const rec = dag.getContent(ctid);
  if (!rec) return fail(404, "Content record not found");
  const email = _emailDisputeRefusal(rec, gateAt ?? now);
  if (email) return email;
  if (rec.status === CONTENT_STATUS.RETRACTED) return fail(403, "Content has been retracted — dispute not allowed");
  if (rec.status === CONTENT_STATUS.DISPUTED) return fail(403, "Content is already under dispute — wait for adjudication result");
  if (rec.status === CONTENT_STATUS.PENDING_REVIEW) return fail(403, "Content is pending review — wait for 24-hour grace period");
  // Async-prescan: the classifier verdict drives the disputer's
  // evidence panel (AI signal). Wait for PRESCAN_COMPLETED before
  // accepting the dispute.
  if ((rec.prescan_status || "completed") !== "completed") {
    return fail(409, "Content prescan still pending — retry in a few seconds");
  }

  const disputer = dag.getIdentity(disputer_tip_id);
  if (!disputer) return fail(404, "Disputer TIP-ID not found");
  if (_adjudicationBlocked(disputer, now)) {
    return fail(403, "Organizations cannot file disputes", "adjudication_personal_only");
  }
  if (dag.isRevoked(disputer_tip_id)) return fail(403, "Disputer TIP-ID is revoked");

  // No self-disputes — covers author of record, the signer (relevant in
  // EMPLOYED / HOSTED attribution modes where signer differs from author),
  // and every entry in the authors[] array (multi-author registrations).
  // Mirrors canVerify's "Cannot verify your own content" symmetry: an
  // entity associated with a piece of content cannot dispute it. Same
  // predicate runs at API CheckTx and commit DeliverTx, so a direct tx
  // submission bypassing the API gets dropped consistently.
  if (disputer_tip_id === rec.author_tip_id) return fail(403, "Cannot dispute your own content");
  if (disputer_tip_id === rec.signer_tip_id) return fail(403, "Cannot dispute content you signed");
  if (Array.isArray(rec.authors) && rec.authors.some(a => a && a.tip_id === disputer_tip_id)) {
    return fail(403, "Cannot dispute content you are listed as an author of");
  }

  const disputerScore = scoring.getScore(disputer_tip_id).score;
  if (disputerScore < DISPUTE.MIN_SCORE_TO_DISPUTE) {
    return fail(403, `Score must be >= ${DISPUTE.MIN_SCORE_TO_DISPUTE} to dispute (current: ${disputerScore})`);
  }
  if (dag.hasDispute(ctid, disputer_tip_id)) return fail(409, "You have already disputed this content");

  // Origin-mismatch eligibility — the (declared → claimed) transition
  // must be one the verdict path actually acts on. See
  // ELIGIBLE_ORIGIN_MISMATCHES above for the rationale.
  if (reason === DISPUTE_REASON.ORIGIN_MISMATCH) {
    const declared = rec.origin_code;
    if (declared === claimed_origin) {
      return fail(400, `claimed_origin must differ from declared origin (${declared})`);
    }
    if (!ELIGIBLE_ORIGIN_MISMATCHES.has(`${declared}:${claimed_origin}`)) {
      return fail(400, `Origin transition ${declared}→${claimed_origin} is not a disputable mismatch — eligible: ${ELIGIBLE_ORIGIN_MISMATCH_LIST}`);
    }
  }

  // Each evidence body backs at most one dispute. Reusing the same
  // evidence_hash across disputes would tangle takedown / attribution /
  // audit semantics, so disputers must vary the body (or omit it).
  // Walks DAG state, so the accept/reject decision is identical at
  // CheckTx and at commit-handler DeliverTx — consensus-deterministic.
  if (evidence_hash) {
    const collision = dag.getTxsByType(TX_TYPES.CONTENT_DISPUTED)
      .find(t => t.data?.evidence_hash === evidence_hash);
    if (collision) {
      return fail(409, "evidence_hash already used by another dispute — vary the evidence body to produce a unique hash");
    }
  }

  // Phase 3 abuse prevention — rolling per-filer rate limit. Count
  // CONTENT_DISPUTED txs by this disputer within the trailing window
  // (excluding auto-cascade txs, which carry node_id, not a user
  // disputer_tip_id). A user-filed dispute that already failed
  // validation never lands as a tx, so this count only sees committed
  // filings — same value at CheckTx and DeliverTx. The cutoff derives
  // from the caller's `now` (tx.timestamp at commit), never the local
  // clock: a wall-clock read here forks state at the window edge.
  const windowCutoffMs = now - DISPUTE.FILER_WINDOW_MS;
  const filerCount = dag.getTxsByType(TX_TYPES.CONTENT_DISPUTED)
    .filter(t => t.data?.disputer_tip_id === disputer_tip_id
      && !t.data?.auto
      && t.timestamp >= windowCutoffMs)
    .length;
  if (filerCount >= DISPUTE.MAX_PER_FILER_PER_WINDOW) {
    const days = Math.round(DISPUTE.FILER_WINDOW_MS / 86_400_000);
    return fail(
      429,
      `Monthly dispute filing limit reached (${DISPUTE.MAX_PER_FILER_PER_WINDOW} per ${days} days). Try again later.`,
    );
  }

  return ok();
}

// Node-filed disputes (review escalation, creator fast-forward) skip canDispute's
// person checks, never this one.
function canAutoDispute(dag, { ctid }, { at_ms }) {
  return _emailDisputeRefusal(dag.getContent(ctid), at_ms) || ok();
}

// Opening, claiming or confirming a review. Dismiss and recuse stay open, so a
// review already running on an email can still end (back to registered).
function canReviewContent(dag, { ctid }, { at_ms }) {
  if (isPrivateEmailRecord(dag.getContent(ctid), at_ms)) {
    return fail(403, "An email record is private: it is never reviewed", "email_not_reviewable");
  }
  return ok();
}

// The way into review is a flagged verdict, so an email never gets one.
function canCompletePrescan(dag, { ctid, flagged, tier }, { at_ms }) {
  const flaggedVerdict = flagged === true || tier === PRESCAN_TIERS.HIGH || tier === PRESCAN_TIERS.CRITICAL;
  if (flaggedVerdict && isPrivateEmailRecord(dag.getContent(ctid), at_ms)) {
    return fail(400, "An email record is never scanned, so it cannot carry a flagged verdict", "email_not_scanned");
  }
  return ok();
}

function canCommitVote(dag, { ctid, juror_tip_id, is_appeal = false }, { now }) {
  const juror = dag.getIdentity(juror_tip_id);
  if (!juror) return fail(404, is_appeal ? "Expert TIP-ID not found" : "Juror TIP-ID not found");
  if (dag.isRevoked(juror_tip_id)) return fail(403, is_appeal ? "Expert TIP-ID is revoked" : "Juror TIP-ID is revoked");

  const summonsTxs = dag.getTxsByTypeAndCtid(TX_TYPES.JURY_SUMMONS, ctid)
    .filter(t => t.data?.juror_tip_id === juror_tip_id && (!!t.data?.is_appeal) === is_appeal);
  if (!summonsTxs.length) {
    return fail(403, is_appeal ? "You were not summoned as an expert for this appeal" : "You were not summoned as a juror for this dispute");
  }

  const commitDeadline = summonsTxs[0].data.commit_deadline;
  if (now > commitDeadline) return fail(403, "Commit window has closed");

  const existing = dag.getTxsByTypeAndCtid(TX_TYPES.JURY_VOTE_COMMIT, ctid)
    .find(t => t.data?.juror_tip_id === juror_tip_id && (!!t.data?.is_appeal) === is_appeal);
  if (existing) return fail(409, "You have already submitted a vote commitment");

  return ok();
}

function canRevealVote(dag, { ctid, juror_tip_id, is_appeal = false, vote, salt }, { now, shake256 }) {
  const juror = dag.getIdentity(juror_tip_id);
  if (!juror) return fail(404, is_appeal ? "Expert TIP-ID not found" : "Juror TIP-ID not found");

  const summonsTxs = dag.getTxsByTypeAndCtid(TX_TYPES.JURY_SUMMONS, ctid)
    .filter(t => t.data?.juror_tip_id === juror_tip_id && (!!t.data?.is_appeal) === is_appeal);
  if (!summonsTxs.length) {
    return fail(403, is_appeal ? "You were not summoned as an expert" : "You were not summoned as a juror");
  }

  const commitDeadline = summonsTxs[0].data.commit_deadline;
  const revealDeadline = summonsTxs[0].data.reveal_deadline;
  if (now < commitDeadline) return fail(403, "Reveal window has not opened yet");
  if (now > revealDeadline) return fail(403, "Reveal window has closed");

  const commitTx = dag.getTxsByTypeAndCtid(TX_TYPES.JURY_VOTE_COMMIT, ctid)
    .find(t => t.data?.juror_tip_id === juror_tip_id && (!!t.data?.is_appeal) === is_appeal);
  if (!commitTx) return fail(404, "No vote commitment found");
  if (shake256(`${vote}:${salt}`) !== commitTx.data.commitment) return fail(403, "Vote does not match commitment");

  const existingReveal = dag.getTxsByTypeAndCtid(TX_TYPES.JURY_VOTE_REVEAL, ctid)
    .find(t => t.data?.juror_tip_id === juror_tip_id && (!!t.data?.is_appeal) === is_appeal);
  if (existingReveal) return fail(409, "You have already revealed your vote");

  return ok();
}

// ─── Appeal ────────────────────────────────────────────────────────────────

function canFileAppeal(dag, { ctid, appellant_tip_id }, { now }) {
  const adjTxs = dag.getTxsByTypeAndCtid(TX_TYPES.ADJUDICATION_RESULT, ctid);
  if (!adjTxs.length) return fail(404, "No Stage 2 verdict found for this content");

  const existingAppeal = dag.getTxsByTypeAndCtid(TX_TYPES.APPEAL_FILED, ctid);
  if (existingAppeal.length) return fail(409, "Appeal already filed for this content");

  const verdictTime = adjTxs[0].timestamp;
  if (now - verdictTime > APPEAL.FILING_WINDOW_HOURS * 3600000) {
    return fail(403, "Appeal filing window has expired");
  }

  const rec = dag.getContent(ctid);
  const disputeTxs = dag.getTxsByTypeAndCtid(TX_TYPES.CONTENT_DISPUTED, ctid);
  const disputerTipId = disputeTxs[0]?.data?.disputer_tip_id;
  const authorTipId = rec?.author_tip_id;
  if (appellant_tip_id !== authorTipId && appellant_tip_id !== disputerTipId) {
    return fail(403, "Only the content author or the original disputer can file an appeal");
  }

  const appellant = dag.getIdentity(appellant_tip_id);
  if (!appellant) return fail(404, "Appellant TIP-ID not found");
  if (dag.isRevoked(appellant_tip_id)) return fail(403, "Appellant TIP-ID is revoked");

  return ok();
}

// ─── Revocation ────────────────────────────────────────────────────────────

const VALID_REVOKE_TYPES = [
  TX_TYPES.REVOKE_VOLUNTARY,
  TX_TYPES.REVOKE_VP,
  TX_TYPES.REVOKE_DECEASED,
  TX_TYPES.REVOKE_DEVICE,
];

function canRevoke(dag, { tx_type, tip_id, issuing_vp_id }) {
  if (!VALID_REVOKE_TYPES.includes(tx_type)) {
    return fail(400, `Invalid tx_type. Must be one of: ${VALID_REVOKE_TYPES.join(", ")}`);
  }
  const issuingVp = dag.getVP && dag.getVP(issuing_vp_id);
  if (!issuingVp) return fail(403, `Issuing VP not found: ${issuing_vp_id}`);
  if (issuingVp.status !== "active") return fail(403, `Issuing VP is not active: ${issuing_vp_id}`);

  const identity = dag.getIdentity(tip_id);
  if (!identity) return fail(404, "TIP-ID not found");

  return ok();
}

// ─── Domain binding ─────────────────────────────────────────────────────────
//
// Same dual-call-site pattern as canRegisterContent / canRegisterIdentity:
//   - domain-service.register (API time) — fast user-visible 409
//   - commit-handler._statefulCheck (consensus time) — closes the
//     gossip-bypass gap so a tx submitted directly to a peer can't
//     silently overwrite an existing binding
//
// Returns "already bound" only when the existing row is for a DIFFERENT
// tip_id AND it's currently verified. Re-binding the SAME tip_id is
// allowed (re-verify path, post-revoke re-claim); a "revoked" row also
// doesn't block a new claimant.
function canBindDomain(dag, { tip_id, domain, at_ms }) {
  if (typeof dag.getDomainBinding !== "function") return ok();
  const taken = (b) => fail(409, `Domain "${b.domain}" is already bound to a different TIP-ID`);
  if (!websiteProtectionOn(at_ms)) {
    const existing = dag.getDomainBinding(domain);
    if (!existing) return ok();
    if (existing.tip_id === tip_id) return ok();
    if (existing.binding_state !== "verified") return ok();
    return taken(existing);
  }
  // Website protection: "www.x" and "x" are one site, and a binding past
  // its expiry (proof not renewed) no longer blocks whoever proves control
  // now. A live binding to someone else still does.
  const key = siteKey(domain);
  for (const d of [key, "www." + key]) {
    const b = dag.getDomainBinding(d);
    if (b && b.tip_id !== tip_id && _bindingLive(b, at_ms)) return taken(b);
  }
  return ok();
}

// ─── Committee rotation (§4 + #34 — chain-of-trust) ─────────────────────────
//
// Validates a COMMITTEE_ROTATION tx for both call sites:
//   - bullshark proposer (before broadcasting): bail early if the would-be
//     rotation can't possibly land (e.g. rotation_number wrong, committee
//     malformed) so we don't waste a round
//   - commit-handler (DeliverTx): final gate before writing committee_history
//
// Crypto helpers (shake256, canonicalJson, mldsaVerify) are injected via opts
// so this module stays free of crypto-library import side effects (matches
// canRevealVote's pattern of injected shake256). All checks are deterministic
// over DAG state — same accept/reject decision on every node.
function canCommitteeRotation(dag, { rotation_number, effective_round, new_committee, payload_hash, cosignatures }, opts = {}) {
  const { shake256, canonicalJson, mldsaVerify, commitRound } = opts;

  // Structural — invariants the wire schema doesn't enforce.
  if (typeof rotation_number !== "number" || !Number.isInteger(rotation_number) || rotation_number < 1) {
    return fail(400, `invalid rotation_number: ${rotation_number}`);
  }
  if (typeof effective_round !== "number" || !Number.isInteger(effective_round) || effective_round < 0) {
    return fail(400, `invalid effective_round: ${effective_round}`);
  }
  if (!Array.isArray(new_committee) || new_committee.length === 0) {
    return fail(400, "new_committee must be a non-empty array");
  }
  for (const m of new_committee) {
    if (!m || typeof m.node_id !== "string" || typeof m.public_key !== "string") {
      return fail(400, "new_committee entries must have {node_id, public_key} strings");
    }
  }

  // Monotonicity — rotation_number must be exactly latest + 1 (no gaps,
  // no duplicates). Chain-of-trust walker depends on this contiguity.
  const existing = dag.getCommitteeRotation(rotation_number);
  if (existing) return fail(409, `rotation_number ${rotation_number} already exists`);

  const latest = dag.getLatestRotation();
  const expected = (latest?.rotation_number ?? -1) + 1;
  if (rotation_number !== expected) {
    return fail(409, `rotation_number ${rotation_number} non-monotonic (expected ${expected})`);
  }
  if (latest && effective_round <= latest.effective_round) {
    return fail(409, `effective_round ${effective_round} not > prev rotation's ${latest.effective_round}`);
  }
  // No rotation takes effect around the deterministic-commit activation R*: one proposed in the
  // 2 x LEAD rounds before it could commit under either rule. Judged on the record alone.
  const detActivation = _detActivationRound();
  if (Number.isSafeInteger(detActivation) && detActivation < Number.MAX_SAFE_INTEGER
    && effective_round >= detActivation - _rotationLead() && effective_round < detActivation + 2 * _rotationLead()) {
    return fail(409, `effective_round ${effective_round} falls in the rotation hold around the deterministic-commit activation round ${detActivation}`);
  }
  // Future-activation gate: a rotation must commit BEFORE its activation
  // round so every node applies it to committee_history ahead of time. A
  // late commit is rejected identically everywhere (commitRound is the
  // anchor's round, consensus state) and the boundary re-proposes with a
  // fresh activation; a committee can never flip retroactively.
  if (typeof commitRound === "number" && commitRound > 0 && effective_round <= commitRound) {
    return fail(409, `effective_round ${effective_round} not beyond commit round ${commitRound}`);
  }
  // From the deterministic-commit activation a rotation must take effect at
  // least ROTATION_ACTIVATION_LEAD_ROUNDS after the anchor that commits it, so
  // a node deciding a wave has always applied the rotation in force there
  // (the decider waits until it has applied anchors that far back).
  if (typeof commitRound === "number" && commitRound > 0 && _detActiveAtRound(commitRound)
    && effective_round < commitRound + _rotationLead()) {
    return fail(409, `effective_round ${effective_round} is less than ${_rotationLead()} rounds after commit round ${commitRound}`);
  }

  // Cryptographic — ≥ 2f+1 sigs from PREVIOUS committee endorsing the
  // payload_hash. Skipped when crypto helpers aren't injected (proposer
  // can run structural-only check before signing; commit-handler always
  // injects so signatures are checked at DeliverTx).
  if (!shake256 || !canonicalJson || !mldsaVerify) {
    return ok();
  }

  return _rotationSignatures(dag, { rotation_number, effective_round, new_committee, payload_hash, cosignatures },
    { shake256, canonicalJson, mldsaVerify }).result;
}

/**
 * The signature part of canCommitteeRotation, on its own: state "signed" (a correct payload hash and
 * a quorum of valid signatures from the stored previous committee), "unknown" (the previous rotation
 * is not stored here) or "unsigned" (it can never take effect). Independent of the commit round.
 */
function _rotationSignatures(dag, { rotation_number, effective_round, new_committee, payload_hash, cosignatures }, { shake256, canonicalJson, mldsaVerify }) {
  const prev = dag.getCommitteeRotation(rotation_number - 1);
  if (!prev || !Array.isArray(prev.committee) || prev.committee.length === 0) {
    return { state: "unknown", result: fail(409, `previous rotation ${rotation_number - 1} not found or empty`) };
  }

  // Recompute payload_hash from the canonical claim — catches tampering
  // where signers signed a different hash than the tx now carries.
  const expectedHash = shake256(canonicalJson({
    rotation_number, effective_round, committee: new_committee,
  }));
  if (payload_hash !== expectedHash) {
    return { state: "unsigned", result: fail(400, "payload_hash does not match canonical(rotation_number, effective_round, new_committee)") };
  }

  if (!Array.isArray(cosignatures) || cosignatures.length === 0) {
    return { state: "unsigned", result: fail(400, "cosignatures must be a non-empty array") };
  }

  // Pubkey lookup from previous rotation's committee — NOT from peer-
  // provided nodes table. This is what closes the chicken-and-egg in
  // fresh-joiner verification.
  const prevPubkeys = Object.create(null);
  for (const m of prev.committee) {
    if (m && m.node_id && m.public_key) prevPubkeys[m.node_id] = m.public_key;
  }

  let validSigs = 0;
  const seen = new Set();
  for (const c of cosignatures) {
    if (!c || c.signer_kind !== "node" || typeof c.signer_ref !== "string" || typeof c.signature !== "string") continue;
    const signerId = c.signer_ref;
    if (seen.has(signerId)) continue;          // duplicate signers count once
    seen.add(signerId);
    const pubkey = prevPubkeys[signerId];
    if (!pubkey) continue;                     // signer outside previous committee
    const message = `rotation:${payload_hash}:${signerId}`;
    if (mldsaVerify(message, c.signature, pubkey)) {
      validSigs++;
    }
  }

  // Membership change uses the same quorum as cert quorum: computeQuorum
  // (ceil(2n/3)). The old 2f+1 formula degenerated to quorum=1 for prevSize ≤ 3,
  // letting a single member of the previous committee unilaterally rotate
  // membership. computeQuorum gives prevSize 2→2, 3→2, 4→3, 5→4, 6→4 — an
  // honest-supermajority threshold. The aggregated previous-committee signatures
  // this gate requires are produced by the multi-sig rotation coordinator.
  const prevSize = prev.committee.length;
  const quorum = computeQuorum(prevSize);
  if (validSigs < quorum) {
    return { state: "unsigned", result: fail(403, `insufficient sigs: ${validSigs}/${prevSize} from previous committee, need ${quorum}`) };
  }
  return { state: "signed", result: ok() };
}

/** Whether a COMMITTEE_ROTATION record can ever take effect: "signed", "unsigned" or "unknown". */
function rotationSignatureState(dag, data, crypto) {
  const d = data || {};
  if (!Number.isInteger(d.rotation_number) || d.rotation_number < 1 || !Array.isArray(d.new_committee)) return "unsigned";
  try {
    return _rotationSignatures(dag, d, crypto).state;
  } catch {
    return "unknown";
  }
}

module.exports = {
  canRegisterIdentity,
  canRegisterVp,
  canRegisterNode,
  canRegisterContent,
  websiteProtectionOn,
  siteKey,
  liveBindingFor,
  siteOwnerOf,
  mayPublishOn,
  liveSitesOf,
  urlTakeoverPlan,
  takeoverOn,
  canVerify,
  canUpdateOrigin,
  canUpdateRegisteredUrls,
  UPDATE_URLS_ALLOWED_STATUSES,
  canRetract,
  canDispute,
  canAutoDispute,
  canReviewContent,
  canCompletePrescan,
  isPrivateEmailRecord,
  canCommitVote,
  canRevealVote,
  canFileAppeal,
  canRevoke,
  canBindDomain,
  canCommitteeRotation,
  rotationSignatureState,
};
