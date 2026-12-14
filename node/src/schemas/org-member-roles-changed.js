/**
 * @file @tip-protocol/node/src/schemas/org-member-roles-changed.js
 * @description Canonical schema for `ORG_MEMBER_ROLES_CHANGED`: the
 * organization changes an active member's roster roles (node 2.9.26).
 * The organization signs alone, as it does when it removes a member
 * (founder, 2026-12-13); the member sees the change in their history and
 * can always leave.
 *
 * Gated on ORG_MEMBER_ROLES_CHANGE.ACTIVATION_MS on the frozen tx.timestamp:
 * before it every node rejects the tx, exactly as a node without this code
 * does, so a mixed fleet agrees until every node runs 2.9.26.
 *
 * Replay protection:
 *   add_tx_id   binds the signature to one membership instance (a later
 *               re-add has a new add_tx_id)
 *   changed_at  must be fresh (CLAIM_MAX_AGE_MS) and later than the last
 *               change applied to this membership (row.roles_claim), so an
 *               older public signature can never undo a newer change
 *
 * Signed canonical payload (alphabetical):
 *   add_tx_id      string    tx_id of the ORG_MEMBER_ADDED being changed
 *   changed_at     number    epoch ms, freshness and order
 *   extra_roles    string[]  optional; further roles in ORG_MEMBER_ROLES
 *                            order, absent when there is one role
 *   member_tip_id  string    tip://id/... the member
 *   org_tip_id     string    tip://id/... the organization (signer)
 *   role           string    the main role
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const { signPayload, verifyPayload, schemaError, canonicalJson } = require("./_common");
const {
  TX_TYPES, SIGNATURE_SCOPE, SIGNED_BY_KIND, TIP_ID_FIELDS, ORG_MEMBER_STATUS,
} = require("../../../shared/constants");
const { isValidMs, nowMs } = require("../../../shared/time");
const roster = require("./_org-members");

const TX_TYPE = TX_TYPES.ORG_MEMBER_ROLES_CHANGED;
const SIGNATURE_SCOPE_VALUE = SIGNATURE_SCOPE.BODY;
const SIGNED_BY = SIGNED_BY_KIND.SUBJECT;
const SUBJECT_TIP_ID_FIELD = TIP_ID_FIELDS.ORG_TIP_ID;

function sameRoles(row, role, extra) {
  const before = roster.rolesOf(row);
  const after = [role, ...(extra || [])];
  return before.length === after.length && before.every((r, i) => r === after[i]);
}

function checkOpen(atMs, opts) {
  if (!roster.rolesChangeOpen(atMs, opts)) {
    return roster.fail(409, "Changing a team member's roles is not accepted on this network yet", "roles_change_not_open");
  }
  return { ok: true };
}

/**
 * State predicate shared by the API gate and consensus replay. `atMs` is
 * the API clock at submit and the frozen tx.timestamp at commit.
 */
function checkChange(d, dag, atMs, opts) {
  const open = checkOpen(atMs, opts);
  if (!open.ok) return open;
  const fresh = roster.checkClaimFresh(d.changed_at, atMs, "Role change");
  if (!fresh.ok) return fresh;
  const row = dag.getOrgMemberByAddTxId(d.add_tx_id);
  if (!row) return roster.fail(412, `Membership not found: ${d.add_tx_id}`, "membership_not_found");
  if (row.org_tip_id !== d.org_tip_id || row.member_tip_id !== d.member_tip_id) {
    return roster.fail(400, "org_tip_id / member_tip_id do not match the membership", "membership_mismatch");
  }
  if (row.status !== ORG_MEMBER_STATUS.ACTIVE) {
    return roster.fail(409, `Membership is ${row.status}, not active`, "membership_not_active");
  }
  if (row.roles_claim != null && !(d.changed_at > Number(row.roles_claim))) {
    return roster.fail(409, "A newer role change already applies to this member", "roles_change_stale");
  }
  if (sameRoles(row, d.role, d.extra_roles)) {
    return roster.fail(409, "The member already has exactly these roles", "roles_unchanged");
  }
  // Only the organization signs; it must still be a live identity.
  const org = dag.getIdentity(d.org_tip_id);
  if (!org) return roster.fail(412, `org_tip_id not registered on DAG: ${d.org_tip_id}`, "org_tip_id_not_found");
  if (typeof dag.isRevoked === "function" && dag.isRevoked(d.org_tip_id)) {
    return roster.fail(403, `org_tip_id is revoked: ${d.org_tip_id}`, "org_tip_id_revoked");
  }
  return { ok: true };
}

/**
 * Request-envelope validator for POST /v1/identity/:tipId/members/roles.
 *
 * Body shape (snake_case):
 *   org_tip_id, member_tip_id, add_tx_id, role, changed_at, signature   required
 *   extra_roles                                                         optional
 *
 * deps: { dag, urlTipId?, now?, activationMs?, rolesChangeActivationMs? }
 */
function validateRequest(body, deps) {
  if (!body || typeof body !== "object") {
    throw schemaError(400, "request body is required", "body_invalid");
  }
  if (deps && deps.urlTipId !== undefined && body.org_tip_id !== deps.urlTipId) {
    throw schemaError(400, "URL tip_id does not match body.org_tip_id", "tip_id_mismatch");
  }
  if (!body.org_tip_id || !body.member_tip_id || !body.add_tx_id || !body.role
      || !body.changed_at || !body.signature) {
    throw schemaError(
      400,
      "org_tip_id, member_tip_id, add_tx_id, role, changed_at, signature are required",
      "missing_fields",
    );
  }
  if (typeof body.signature !== "string" || body.signature.length === 0) {
    throw schemaError(400, "signature is required", "signature_required");
  }
  const now = deps && typeof deps.now === "number" ? deps.now : nowMs();
  roster.throwIfFailed(checkOpen(now, deps));
  buildSigningPayload(body);
  roster.throwIfFailed(roster.checkActive(now, deps));
  roster.throwIfFailed(roster.checkClaimFresh(body.changed_at, now, "Role change"));

  if (!deps || !deps.dag) return;
  const { dag } = deps;
  roster.throwIfFailed(checkChange(body, dag, now, deps));

  // Mempool guard: two changes for one membership in flight would both pass
  // the committed-state check; the second is refused until the first lands.
  if (typeof dag.getMempoolTxsByTipId === "function") {
    const pending = dag.getMempoolTxsByTipId(body.org_tip_id)
      .filter(t => (t.tx_type === TX_TYPE || t.tx_type === TX_TYPES.ORG_MEMBER_REMOVED)
        && t.data?.add_tx_id === body.add_tx_id);
    if (pending.length > 0) {
      throw schemaError(409, "Another change to this member is still being confirmed", "roles_change_pending");
    }
  }

  const identity = dag.getIdentity(body.org_tip_id);
  if (!verifyPayload(buildSigningPayload(body), body.signature, identity.public_key)) {
    throw schemaError(403, "Signature verification failed", "signature_invalid");
  }
}

function buildSigningPayload(input) {
  if (!input || typeof input !== "object") {
    throw schemaError(400, "input must be an object", "input_invalid");
  }
  if (!roster.isTipId(input.org_tip_id)) {
    throw schemaError(400, "org_tip_id is required (tip://id/...)", "org_tip_id_required");
  }
  if (!roster.isTipId(input.member_tip_id)) {
    throw schemaError(400, "member_tip_id is required (tip://id/...)", "member_tip_id_required");
  }
  if (input.org_tip_id === input.member_tip_id) {
    throw schemaError(400, "org_tip_id and member_tip_id must differ", "member_is_org");
  }
  if (typeof input.add_tx_id !== "string" || input.add_tx_id.length === 0 || input.add_tx_id.length > 512) {
    throw schemaError(400, "add_tx_id is required", "add_tx_id_required");
  }
  roster.assertRole(input.role);
  if (!isValidMs(input.changed_at)) {
    throw schemaError(400, "changed_at must be a valid epoch ms timestamp", "changed_at_invalid");
  }
  const payload = {
    add_tx_id: input.add_tx_id,
    changed_at: input.changed_at,
    member_tip_id: input.member_tip_id,
    org_tip_id: input.org_tip_id,
    role: input.role,
  };
  if (input.extra_roles != null) {
    roster.assertExtraRoles(input.role, input.extra_roles);
    payload.extra_roles = [...input.extra_roles];
  }
  return payload;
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
  const open = checkOpen(tx.timestamp, opts);
  if (!open.ok) return open;
  const active = roster.checkActive(tx.timestamp, opts);
  if (!active.ok) return active;
  try {
    buildSigningPayload(d);
  } catch (err) {
    if (err && err.status) return roster.fail(err.status, err.error || err.message, err.code);
    throw err;
  }
  return checkChange(d, dag, tx.timestamp, opts);
}

module.exports = {
  TX_TYPE,
  validateRequest,
  buildSigningPayload,
  checkChange,
  sameRoles,
  sign,
  verifySignature,
  verifyTx,
  canonicalJson,
  SIGNATURE_SCOPE: SIGNATURE_SCOPE_VALUE,
  SIGNED_BY,
  SUBJECT_TIP_ID_FIELD,
};
