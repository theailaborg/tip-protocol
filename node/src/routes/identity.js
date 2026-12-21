"use strict";

const express = require("express");
const { asyncHandler } = require("../middleware/error-handler");
const { countLookup } = require("./_lookup-count");

function createRouter({ identityService, profileService, keyService, orgMemberService, lookupMeter = null }) {
  const router = express.Router();

  // A lookup of this TIP-ID's own record: counted with the TIP-ID as owner
  // when it resolves, without an owner when it fails.
  function metered(type, req, run) {
    let result;
    try { result = run(); } catch (e) { countLookup(lookupMeter, type, req, null); throw e; }
    countLookup(lookupMeter, type, req, req.params.tipId);
    return result;
  }

  router.post("/identity/register", asyncHandler(async (req, res) => {
    const result = await identityService.register(req.body);
    res.status(202).json(result);
  }));

  // Type-ahead for the roster invite box. Same segment count as
  // /identity/:tipId, so it must be mounted first.
  router.get("/identity/search", asyncHandler((req, res) => {
    // A search is a TIP-ID lookup the Lab pays for: counted once per search, with no owner.
    let out; try { out = identityService.search(req.query); } finally { countLookup(lookupMeter, "tipid", req, null); }
    res.json(out);
  }));

  router.post("/identity/:tipId/registry", asyncHandler(async (req, res) => {
    res.status(202).json(await identityService.attachRegistry(req.params.tipId, req.body));
  }));

  router.get("/identity/:tipId", asyncHandler((req, res) => {
    res.json(metered("tipid", req, () => identityService.resolve(req.params.tipId)));
  }));

  // Resolve an existing tip_id from a gov-id-derived dedup_hash. Mounted
  // BEFORE /identity/:tipId so the static path matches first (Express's
  // first-defined-wins ordering would also handle it, but it's explicit).
  // Returns 404 when no identity has been registered with this dedup_hash —
  // i.e. the user should go down the registration path, not recovery.
  router.get("/identity/by-dedup-hash/:dedupHash", asyncHandler((req, res) => {
    res.json(identityService.findByDedupHash(req.params.dedupHash));
  }));

  router.post("/identity/verify-ownership", asyncHandler((req, res) => {
    res.json(identityService.verifyOwnership(req.body));
  }));

  router.get("/identity/:tipId/score", asyncHandler((req, res) => {
    res.json(identityService.getScore(req.params.tipId));
  }));

  router.get("/identity/:tipId/history", asyncHandler((req, res) => {
    res.json(metered("history", req, () => identityService.getHistory(req.params.tipId)));
  }));

  router.get("/identity/:tipId/activity", asyncHandler((req, res) => {
    res.json(metered("history", req, () => identityService.getActivity(req.params.tipId, req.query)));
  }));

  // ── Profile preferences (sparse update via UPDATE_PROFILE tx) ────────
  // Single endpoint covers any user-settable identity field. v1 has one
  // field: reviewer_consent (opt-in to be selected as an adjudicator
  // across review / jury / expert panels). Adding new preferences =
  // extend schemas/update-profile.KNOWN_FIELDS; this endpoint stays
  // unchanged.
  router.get("/identity/:tipId/profile", asyncHandler((req, res) => {
    res.json(profileService.getProfile(req.params.tipId));
  }));

  router.post("/identity/:tipId/profile", asyncHandler((req, res) => {
    res.status(202).json(profileService.updateProfile(req.params.tipId, req.body));
  }));

  // Convenience aliases over the generic /profile POST. The client signs
  // the same canonical UPDATE_PROFILE payload — these routes pin a single
  // consent field so the API reads as intent rather than a generic mutation.
  router.post("/identity/:tipId/become-reviewer", asyncHandler((req, res) => {
    res.status(202).json(profileService.becomeReviewer(req.params.tipId, req.body));
  }));

  router.post("/identity/:tipId/stop-reviewing", asyncHandler((req, res) => {
    res.status(202).json(profileService.stopReviewing(req.params.tipId, req.body));
  }));

  router.post("/identity/:tipId/become-juror", asyncHandler((req, res) => {
    res.status(202).json(profileService.becomeJuror(req.params.tipId, req.body));
  }));

  router.post("/identity/:tipId/stop-juror", asyncHandler((req, res) => {
    res.status(202).json(profileService.stopJuror(req.params.tipId, req.body));
  }));

  router.post("/identity/:tipId/become-expert", asyncHandler((req, res) => {
    res.status(202).json(profileService.becomeExpert(req.params.tipId, req.body));
  }));

  router.post("/identity/:tipId/stop-expert", asyncHandler((req, res) => {
    res.status(202).json(profileService.stopExpert(req.params.tipId, req.body));
  }));

  // ── Key lifecycle (KEY_ROTATED / KEY_RECOVERY) ──────────────────────
  // Rotation: client signs the canonical body with their CURRENT (OLD)
  // private key. The chain closes the OLD entity_keys row and appends
  // the NEW one at effective_at — old signatures still verify because
  // historical lookup is time-anchored on tx.timestamp.
  // Public key chain (oldest first) for client-side verification of
  // rotated identities: walk from the tip_id-anchored root key to the
  // key valid at any tx timestamp.
  router.get("/identity/:tipId/keys", asyncHandler((req, res) => {
    res.json(keyService.getKeyHistory(req.params.tipId));
  }));

  router.post("/identity/:tipId/keys/rotate", asyncHandler((req, res) => {
    res.status(202).json(keyService.rotateKey({ ...req.body, tip_id: req.params.tipId }));
  }));

  // Recovery: VP signs the canonical body after off-chain re-verification.
  // Same atomic close+append, but the chain trusts the VP attestation
  // because the user has lost possession of the OLD key.
  router.post("/identity/:tipId/keys/recover", asyncHandler(async (req, res) => {
    res.status(202).json(await keyService.recoverKey({ ...req.body, tip_id: req.params.tipId }));
  }));

  router.get("/identity/:tipId/platform-links", asyncHandler((req, res) => {
    const tipId = decodeURIComponent(req.params.tipId);
    res.json(identityService.getPlatformLinks(tipId));
  }));

  router.post("/identity/:tipId/unlink-platform", asyncHandler(async (req, res) => {
    const tipId = decodeURIComponent(req.params.tipId);
    const result = await identityService.unlinkPlatform({
      tipId,
      platform: req.body.platform,
      linkTxId: req.body.link_tx_id,
      signature: req.body.signature,
      claimedAt: req.body.claimed_at,
    });
    res.status(202).json(result);
  }));

  // ── Organization roster (ORG_MEMBER_INVITED / ADDED / REMOVED) ──────
  // :tipId is whoever signs: the org on invite, the person on accept,
  // either party on remove. Reads are per org (members) or per person
  // (invites, memberships).
  router.get("/identity/:tipId/members", asyncHandler(async (req, res) => {
    const tipId = decodeURIComponent(req.params.tipId);
    res.json(await orgMemberService.listMembers(tipId, req.query));
  }));

  router.post("/identity/:tipId/members/invite", asyncHandler(async (req, res) => {
    const tipId = decodeURIComponent(req.params.tipId);
    res.status(202).json(await orgMemberService.invite({ urlTipId: tipId, body: req.body }));
  }));

  router.post("/identity/:tipId/members/cancel-invite", asyncHandler((req, res) => {
    const tipId = decodeURIComponent(req.params.tipId);
    res.status(202).json(orgMemberService.cancelInvite({ urlTipId: tipId, body: req.body }));
  }));

  router.post("/identity/:tipId/members/accept", asyncHandler(async (req, res) => {
    const tipId = decodeURIComponent(req.params.tipId);
    res.status(202).json(await orgMemberService.accept({ urlTipId: tipId, body: req.body }));
  }));

  router.post("/identity/:tipId/members/remove", asyncHandler((req, res) => {
    const tipId = decodeURIComponent(req.params.tipId);
    res.status(202).json(orgMemberService.remove({ urlTipId: tipId, body: req.body }));
  }));

  // 2.9.26: the organization changes an active member's roles.
  router.post("/identity/:tipId/members/roles", asyncHandler((req, res) => {
    const tipId = decodeURIComponent(req.params.tipId);
    res.status(202).json(orgMemberService.changeRoles({ urlTipId: tipId, body: req.body }));
  }));

  router.get("/identity/:tipId/invites", asyncHandler((req, res) => {
    const tipId = decodeURIComponent(req.params.tipId);
    res.json(orgMemberService.listInvites(tipId));
  }));

  router.get("/identity/:tipId/memberships", asyncHandler((req, res) => {
    const tipId = decodeURIComponent(req.params.tipId);
    res.json(orgMemberService.listMemberships(tipId));
  }));

  router.post("/identity/:tipId/link-platform", asyncHandler(async (req, res) => {
    const tipId = decodeURIComponent(req.params.tipId);
    const result = await identityService.linkPlatform({
      tipId,
      platform: req.body.platform,
      profileUrl: req.body.profile_url,
      claimSignature: req.body.claim_signature,
      claimedAt: req.body.claimed_at,
      vpId: req.body.vp_id,
      vpOauthSignature: req.body.vp_oauth_signature,
      vpOauthHandle: req.body.vp_oauth_handle,
      vpOauthVerifiedAt: req.body.vp_oauth_verified_at,
    });
    res.status(202).json(result);
  }));

  return router;
}

module.exports = { createRouter };
