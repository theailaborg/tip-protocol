/**
 * @file @tip-protocol/node/src/schemas/org-member-invited.js
 * @description Canonical schema for `ORG_MEMBER_INVITED`: an organization
 * invites a registered personal TIP-ID onto its roster.
 *
 * Trust model: SUBJECT-signed by the organization. The invite is public
 * state (any node can list it for the invitee, whichever VP issued either
 * identity) but binds nothing: the person is on the roster only once they
 * commit ORG_MEMBER_ADDED referencing this tx. The invite is usable for
 * ORG_MEMBERS.INVITE_TTL_MS after tx.timestamp and never consumes a seat.
 *
 * Signed canonical payload (4 fields, alphabetical):
 *   invited_at     number  epoch ms, freshness window (CLAIM_MAX_AGE_MS)
 *   member_tip_id  string  tip://id/... the invited person
 *   org_tip_id     string  tip://id/... the inviting organization (signer)
 *   role           string  roster role token (e.g. "author")
 *
 * From ORG_MEMBER_EXTRA_ROLES.ACTIVATION_MS (on the frozen tx.timestamp) a
 * fifth field is signed when present, and only then:
 *   extra_roles    string[] further roster roles, ORG_MEMBER_ROLES order
 * Before that time it is ignored everywhere (signature, checks, storage),
 * exactly as on a node without this code, so a mixed fleet cannot disagree.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const { signPayload, verifyPayload, schemaError, canonicalJson } = require("./_common");
const {
  TX_TYPES, SIGNATURE_SCOPE, SIGNED_BY_KIND, TIP_ID_FIELDS,
} = require("../../../shared/constants");
const { isValidMs, nowMs } = require("../../../shared/time");
const roster = require("./_org-members");

const TX_TYPE = TX_TYPES.ORG_MEMBER_INVITED;
const SIGNATURE_SCOPE_VALUE = SIGNATURE_SCOPE.BODY;
const SIGNED_BY = SIGNED_BY_KIND.SUBJECT;
const SUBJECT_TIP_ID_FIELD = TIP_ID_FIELDS.ORG_TIP_ID;

/**
 * State predicate shared by the API gate and consensus replay. `atMs` is
 * the API clock at submit and the frozen tx.timestamp at commit.
 */
function checkInvite(d, dag, atMs, opts) {
  if (d.extra_roles != null && roster.extraRolesOpen(atMs, opts)) {
    try {
      roster.assertExtraRoles(d.role, d.extra_roles);
    } catch (err) {
      return roster.fail(err.status || 400, err.error || err.message, err.code || "extra_roles_invalid");
    }
  }
  // The signed invited_at may be used once per pair, or a cancelled invite
  // could be resubmitted by anyone from the public chain data.
  const fresh = roster.checkClaimFresh(d.invited_at, atMs, "Invite");
  if (!fresh.ok) return fresh;
  const parties = roster.resolveParties(dag, d.org_tip_id, d.member_tip_id);
  if (!parties.ok) return parties;
  const rows = dag.getOrgMembersByOrg(d.org_tip_id) || [];
  if (rows.some(r => r.member_tip_id === d.member_tip_id && Number(r.invited_claim) === d.invited_at)) {
    return roster.fail(409, "This invite signature was already used", "invite_replayed");
  }
  const dayLimit = roster.dayInviteLimit(dag, d.org_tip_id, atMs);
  if (roster.invitesInLastDay(dag, d.org_tip_id, atMs).length >= dayLimit) {
    return roster.fail(409, `Organization has sent too many invites in 24 hours (limit ${dayLimit})`, "invite_rate_limited");
  }
  if (roster.activeMembership(dag, d.org_tip_id, d.member_tip_id)) {
    return roster.fail(409, `${d.member_tip_id} is already a member of ${d.org_tip_id}`, "already_member");
  }
  if (roster.openInviteFor(dag, d.org_tip_id, d.member_tip_id, atMs)) {
    return roster.fail(409, `An open invite already exists for ${d.member_tip_id}`, "invite_pending");
  }
  const limit = roster.memberLimit(dag, d.org_tip_id, atMs);
  if (roster.activeMembers(dag, d.org_tip_id).length >= limit) {
    return roster.fail(409, `Organization has no free seat (limit ${limit})`, "member_limit_reached");
  }
  const inviteLimit = roster.openInviteLimit(dag, d.org_tip_id, atMs);
  if (roster.openInvites(dag, d.org_tip_id, atMs).length >= inviteLimit) {
    return roster.fail(409, `Organization has too many open invites (limit ${inviteLimit})`, "invite_limit_reached");
  }
  return { ok: true };
}

/**
 * Request-envelope validator for POST /v1/identity/:tipId/members/invite.
 *
 * Body shape (snake_case):
 *   org_tip_id, member_tip_id, role, invited_at, signature   required
 *   extra_roles                                             optional, from activation
 *
 * deps: { dag, urlTipId?, now?, activationMs? }
 */
function validateRequest(body, deps) {
  if (!body || typeof body !== "object") {
    throw schemaError(400, "request body is required", "body_invalid");
  }
  if (deps && deps.urlTipId !== undefined && body.org_tip_id !== deps.urlTipId) {
    throw schemaError(400, "URL tip_id does not match body.org_tip_id", "tip_id_mismatch");
  }
  if (!body.org_tip_id || !body.member_tip_id || !body.role || !body.invited_at || !body.signature) {
    throw schemaError(400, "org_tip_id, member_tip_id, role, invited_at, signature are required", "missing_fields");
  }
  if (typeof body.signature !== "string" || body.signature.length === 0) {
    throw schemaError(400, "signature is required", "signature_required");
  }
  const now = deps && typeof deps.now === "number" ? deps.now : nowMs();
  // A client that asks for extra roles early is told so rather than having
  // them dropped: the person would otherwise join with one role only.
  const withExtra = body.extra_roles != null;
  if (withExtra && !roster.extraRolesOpen(now, deps)) {
    throw schemaError(409, "More than one role per team member is not accepted yet", "extra_roles_not_open");
  }
  buildSigningPayload(body, { withExtraRoles: withExtra });

  roster.throwIfFailed(roster.checkActive(now, deps));
  roster.throwIfFailed(roster.checkClaimFresh(body.invited_at, now, "Invite"));

  if (!deps || !deps.dag) return;
  const { dag } = deps;
  roster.throwIfFailed(checkInvite(body, dag, now, deps));

  // Mempool guard: a second invite for the same pair while the first is
  // still pending would otherwise both pass the committed-state check.
  if (typeof dag.getMempoolTxsByTipId === "function") {
    const pending = dag.getMempoolTxsByTipId(body.org_tip_id)
      .filter(t => t.tx_type === TX_TYPE && t.data?.member_tip_id === body.member_tip_id);
    if (pending.length > 0) {
      throw schemaError(409, `An invite for ${body.member_tip_id} is already pending`, "invite_pending");
    }
  }

  const identity = dag.getIdentity(body.org_tip_id);
  if (!verifyPayload(buildSigningPayload(body, { withExtraRoles: withExtra }), body.signature, identity.public_key)) {
    throw schemaError(403, "Signature verification failed", "signature_invalid");
  }
}

/**
 * `opts.withExtraRoles` adds the signed `extra_roles` when the input has it.
 * Without it the payload is the original four fields, which is what every
 * node signs and checks for a tx stamped before the activation time.
 */
function buildSigningPayload(input, opts) {
  if (!input || typeof input !== "object") {
    throw schemaError(400, "input must be an object", "input_invalid");
  }
  if (!roster.isTipId(input.org_tip_id)) {
    throw schemaError(400, "org_tip_id is required (tip://id/...)", "org_tip_id_required");
  }
  if (!roster.isTipId(input.member_tip_id)) {
    throw schemaError(400, "member_tip_id is required (tip://id/...)", "member_tip_id_required");
  }
  roster.assertRole(input.role);
  if (!isValidMs(input.invited_at)) {
    throw schemaError(400, "invited_at must be a valid epoch ms timestamp", "invited_at_invalid");
  }
  const payload = {
    invited_at: input.invited_at,
    member_tip_id: input.member_tip_id,
    org_tip_id: input.org_tip_id,
    role: input.role,
  };
  if (opts && opts.withExtraRoles && input.extra_roles != null) {
    roster.assertExtraRoles(input.role, input.extra_roles);
    payload.extra_roles = [...input.extra_roles];
  }
  return payload;
}

/**
 * Per-tx signature contract: the signed body includes `extra_roles` only
 * for a tx stamped at or after activation. Before it the field is outside
 * the signature, as on a node without this code; from it an unsigned or
 * altered `extra_roles` fails the signature check.
 */
function getSignatureContract(tx) {
  const open = roster.extraRolesOpen(tx && tx.timestamp);
  return {
    SIGNATURE_SCOPE: SIGNATURE_SCOPE_VALUE,
    SIGNED_BY,
    SUBJECT_TIP_ID_FIELD,
    buildSigningPayload: (data) => buildSigningPayload(data, { withExtraRoles: open }),
  };
}

function sign(payload, privateKeyHex, opts) {
  return signPayload(payload, privateKeyHex, opts);
}

function verifySignature(payload, signatureHex, publicKeyHex) {
  return verifyPayload(payload, signatureHex, publicKeyHex);
}

/**
 * State-level verification at consensus replay. The org's body signature
 * is verified by the unified dispatcher; this enforces the activation gate
 * and the roster invariants on the frozen tx.timestamp.
 */
function verifyTx(tx, dag, opts) {
  const d = tx.data || {};
  const active = roster.checkActive(tx.timestamp, opts);
  if (!active.ok) return active;
  try {
    buildSigningPayload(d, { withExtraRoles: roster.extraRolesOpen(tx.timestamp, opts) });
  } catch (err) {
    if (err && err.status) return roster.fail(err.status, err.error || err.message, err.code);
    throw err;
  }
  return checkInvite(d, dag, tx.timestamp, opts);
}

module.exports = {
  TX_TYPE,
  validateRequest,
  buildSigningPayload,
  getSignatureContract,
  checkInvite,
  sign,
  verifySignature,
  verifyTx,
  canonicalJson,
  SIGNATURE_SCOPE: SIGNATURE_SCOPE_VALUE,
  SIGNED_BY,
  SUBJECT_TIP_ID_FIELD,
};
