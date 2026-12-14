/**
 * @file @tip-protocol/node/src/schemas/_org-members.js
 * @description State helpers shared by the three org roster schemas
 * (ORG_MEMBER_INVITED / ADDED / REMOVED). Every predicate reads committed
 * org_members rows and decides on a frozen `atMs` (tx.timestamp at commit,
 * the API clock at submit), never on wall-clock, so each node answers the
 * same way for the same tx.
 *
 * Roster row lifecycle (pk = invite_tx_id):
 *   invited  -- ORG_MEMBER_INVITED committed; usable for INVITE_TTL_MS
 *   active   -- ORG_MEMBER_ADDED committed; counts toward the seat limit
 *   removed  -- ORG_MEMBER_REMOVED committed; seat freed, row kept
 * An invite past its TTL stays "invited" on chain but is dead: it cannot be
 * accepted and no longer counts as open.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const { schemaError, assertBounded } = require("./_common");
const { nowMs } = require("../../../shared/time");
const {
  ORG_MEMBERS, ORG_MEMBER_ROLES, ORG_MEMBER_EXTRA_ROLES, ORG_MEMBER_ROLES_CHANGE, ORG_MEMBER_STATUS, TIP_ID_TYPES, CLAIM_MAX_AGE_MS,
} = require("../../../shared/constants");

const ROLE_SPEC = Object.freeze({
  field: "role",
  max: ORG_MEMBERS.ROLE_MAX_LENGTH,
  pattern: ORG_MEMBERS.ROLE_PATTERN,
  describe: "a lowercase token (a-z, 0-9, _ or -) starting with a letter",
  required: true,
});

function fail(status, error, code) {
  return { ok: false, status, error, code };
}

/** Throw the schemaError equivalent of a failed predicate result. */
function throwIfFailed(r) {
  if (r && r.ok === false) throw schemaError(r.status, r.error, r.code);
}

function assertRole(role) {
  assertBounded(role, ROLE_SPEC);
  if (!ORG_MEMBER_ROLES.includes(role)) {
    throw schemaError(400, `role must be one of ${ORG_MEMBER_ROLES.join(", ")}`, "role_invalid");
  }
}

/**
 * Extra-roles gate. The signature dispatcher has no node config, so the
 * test-cluster override is read here from the environment (same variable
 * as config.orgMemberExtraRolesActivationMs); `opts.extraRolesActivationMs`
 * wins for tests. Identical on every node, or an isolated cluster only.
 */
function extraRolesActivationMs(opts) {
  if (opts && Number.isFinite(opts.extraRolesActivationMs)) return opts.extraRolesActivationMs;
  const raw = process.env.TIP_ORG_MEMBER_EXTRA_ROLES_ACTIVATION_MS;
  if (raw !== undefined && raw !== "" && /^\d+$/.test(raw.trim())) return parseInt(raw, 10);
  return ORG_MEMBER_EXTRA_ROLES.ACTIVATION_MS;
}

function extraRolesOpen(atMs, opts) {
  return Number.isFinite(atMs) && atMs >= extraRolesActivationMs(opts);
}

/**
 * ORG_MEMBER_ROLES_CHANGED gate, read the same way as the extra-roles gate:
 * `opts.rolesChangeActivationMs` for tests, then the environment (same
 * variable as config.orgMemberRolesChangeActivationMs), then the constant.
 */
function rolesChangeActivationMs(opts) {
  if (opts && Number.isFinite(opts.rolesChangeActivationMs)) return opts.rolesChangeActivationMs;
  const raw = process.env.TIP_ORG_MEMBER_ROLES_CHANGE_ACTIVATION_MS;
  if (raw !== undefined && raw !== "" && /^\d+$/.test(raw.trim())) return parseInt(raw, 10);
  return ORG_MEMBER_ROLES_CHANGE.ACTIVATION_MS;
}

function rolesChangeOpen(atMs, opts) {
  return Number.isFinite(atMs) && atMs >= rolesChangeActivationMs(opts);
}

/**
 * `extra_roles` must be 1 to MAX roster roles other than `role`, each once,
 * in ORG_MEMBER_ROLES order, so one set of roles has exactly one signed form.
 */
function assertExtraRoles(role, extra) {
  const bad = () => schemaError(
    400,
    `extra_roles must list 1 to ${ORG_MEMBER_EXTRA_ROLES.MAX} roles other than role, each once, in this order: ${ORG_MEMBER_ROLES.join(", ")}`,
    "extra_roles_invalid",
  );
  if (!Array.isArray(extra) || extra.length === 0 || extra.length > ORG_MEMBER_EXTRA_ROLES.MAX) throw bad();
  if (!extra.every(r => typeof r === "string")) throw bad();
  const pos = extra.map(r => ORG_MEMBER_ROLES.indexOf(r));
  const inOrder = pos.every((p, i) => p >= 0 && (i === 0 || p > pos[i - 1]));
  if (!inOrder || extra.includes(role)) throw bad();
}

/** Stored form: roles joined by "," (no role can contain one), or null. */
function encodeExtraRoles(extra) {
  return Array.isArray(extra) && extra.length > 0 ? extra.join(",") : null;
}
function decodeExtraRoles(stored) {
  return typeof stored === "string" && stored.length > 0 ? stored.split(",") : [];
}

/** Every roster role a row carries: `role` first, then its extra roles. */
function rolesOf(row) {
  if (!row) return [];
  return [row.role, ...decodeExtraRoles(row.extra_roles)];
}

function isTipId(v) {
  return typeof v === "string" && v.startsWith("tip://id/");
}

/** Fleet-wide gate; `opts.activationMs` overrides the constant (config / tests). */
function activationMs(opts) {
  return opts && Number.isFinite(opts.activationMs) ? opts.activationMs : ORG_MEMBERS.ACTIVATION_MS;
}

function checkActive(atMs, opts) {
  if (!Number.isFinite(atMs) || atMs < activationMs(opts)) {
    return fail(403, "Organization roster is not active on this network yet", "org_members_not_active");
  }
  return { ok: true };
}

// A signed claim time must sit inside the window of the tx that carries it,
// at commit as well as at the API: body signatures are public once gossiped
// or committed, and a relayer picks tx.timestamp.
function checkClaimFresh(claimMs, atMs, label) {
  if (atMs - claimMs > CLAIM_MAX_AGE_MS || claimMs - atMs > ORG_MEMBERS.INVITE_CLAIM_SKEW_MS) {
    return fail(400, `${label} signature has expired (max 15 minutes)`, "claim_expired");
  }
  return { ok: true };
}

const DAY_MS = 24 * 60 * 60 * 1000;

function invitesInLastDay(dag, orgTipId, atMs) {
  return (dag.getOrgMembersByOrg(orgTipId) || []).filter(r => atMs - Number(r.invited_at) < DAY_MS);
}

function dayInviteLimit(dag, orgTipId, atMs) {
  return Math.min(memberLimit(dag, orgTipId, atMs) * ORG_MEMBERS.INVITES_PER_DAY_MULTIPLIER,
    ORG_MEMBERS.MAX_INVITES_PER_DAY);
}

function isInviteExpired(row, atMs) {
  return atMs - row.invited_at > ORG_MEMBERS.INVITE_TTL_MS;
}

function isOpenInvite(row, atMs) {
  return row.status === ORG_MEMBER_STATUS.INVITED && !isInviteExpired(row, atMs);
}

function activeMembers(dag, orgTipId) {
  return (dag.getOrgMembersByOrg(orgTipId) || []).filter(r => r.status === ORG_MEMBER_STATUS.ACTIVE);
}

// On the team at atMs: added on or before it and not removed by then. A cancelled
// invite was never added, so it has no accepted_at.
function membersAt(dag, orgTipId, atMs) {
  return (dag.getOrgMembersByOrg(orgTipId) || []).filter(r =>
    r.accepted_at != null && r.accepted_at <= atMs && (r.removed_at == null || r.removed_at > atMs));
}

function activeMembership(dag, orgTipId, memberTipId) {
  return activeMembers(dag, orgTipId).find(r => r.member_tip_id === memberTipId) || null;
}

function openInvites(dag, orgTipId, atMs) {
  return (dag.getOrgMembersByOrg(orgTipId) || []).filter(r => isOpenInvite(r, atMs));
}

function openInviteFor(dag, orgTipId, memberTipId, atMs) {
  return openInvites(dag, orgTipId, atMs).find(r => r.member_tip_id === memberTipId) || null;
}

function activeMemberships(dag, memberTipId) {
  return (dag.getOrgMembersByMember(memberTipId) || []).filter(r => r.status === ORG_MEMBER_STATUS.ACTIVE);
}

function openInvitesFor(dag, memberTipId, atMs) {
  return (dag.getOrgMembersByMember(memberTipId) || []).filter(r => isOpenInvite(r, atMs));
}

// Consensus seat ceiling, identical on every node. Per-org paid seats are an
// operator policy enforced at the API (seat-allowance-client.js), never here:
// a billing lookup at commit would let nodes disagree. Every limit check in
// the roster schemas goes through this one function.
function seatGate(envName, fleetValue) {
  const raw = process.env[envName];
  if (raw === undefined || raw === "") return fleetValue;
  const n = parseInt(raw, 10);
  if (!Number.isFinite(n) || String(n) !== raw.trim()) {
    throw new Error(`${envName} must be an integer epoch-ms value, got "${raw}"`);
  }
  // A consensus gate: a value that differs from the fleet's forks this node at
  // that time. Say so loudly on every start (tests set it on purpose).
  if (n !== fleetValue && process.env.NODE_ENV !== "test") {
    console.warn(`[tip.org.seats] ${envName}=${n} overrides the network seat activation ` +
      `(${fleetValue}). Every node must use the same value or this node forks. ` +
      "Unset it on mainnet.");
  }
  return n;
}
const SEATS_ACTIVATION_MS = seatGate("TIP_ORG_SEATS_ACTIVATION_MS", ORG_MEMBERS.SEATS_ACTIVATION_MS);
const SEATS_V2_ACTIVATION_MS = seatGate("TIP_ORG_SEATS_V2_ACTIVATION_MS", ORG_MEMBERS.SEATS_V2_ACTIVATION_MS);

// One step per activation, decided by the tx timestamp. The second step only
// applies once the first has, so a cluster pinned before the first stays there.
function memberLimit(_dag, _orgTipId, atMs) {
  const t = Number.isFinite(atMs) ? atMs : nowMs();
  if (t < SEATS_ACTIVATION_MS) return ORG_MEMBERS.LEGACY_MEMBER_LIMIT;
  return t >= SEATS_V2_ACTIVATION_MS ? ORG_MEMBERS.SEATS_V2_MAX_MEMBER_LIMIT : ORG_MEMBERS.MAX_MEMBER_LIMIT;
}

function openInviteLimit(dag, orgTipId, atMs) {
  return Math.min(memberLimit(dag, orgTipId, atMs) * ORG_MEMBERS.OPEN_INVITE_MULTIPLIER,
    ORG_MEMBERS.MAX_OPEN_INVITES);
}

/** Registered, unrevoked identity of the expected type, or a failed result. */
function resolveParty(dag, tipId, expectedType, label) {
  if (!isTipId(tipId)) return fail(400, `${label} must be a tip://id/... string`, `${label}_invalid`);
  const identity = dag.getIdentity(tipId);
  if (!identity) return fail(412, `${label} not registered on DAG: ${tipId}`, `${label}_not_found`);
  if (typeof dag.isRevoked === "function" && dag.isRevoked(tipId)) {
    return fail(403, `${label} is revoked: ${tipId}`, `${label}_revoked`);
  }
  const type = identity.tip_id_type || TIP_ID_TYPES.PERSONAL;
  if (type !== expectedType) {
    return fail(403, `${label} must be a ${expectedType} TIP-ID (got ${type}): ${tipId}`, `${label}_type_invalid`);
  }
  return { ok: true, identity };
}

/** Both roster parties: org is an organization, member is a person, and they differ. */
function resolveParties(dag, orgTipId, memberTipId) {
  const org = resolveParty(dag, orgTipId, TIP_ID_TYPES.ORGANIZATION, "org_tip_id");
  if (!org.ok) return org;
  const member = resolveParty(dag, memberTipId, TIP_ID_TYPES.PERSONAL, "member_tip_id");
  if (!member.ok) return member;
  if (orgTipId === memberTipId) return fail(400, "org_tip_id and member_tip_id must differ", "member_is_org");
  return { ok: true, org: org.identity, member: member.identity };
}

module.exports = {
  ROLE_SPEC,
  fail,
  throwIfFailed,
  assertRole,
  extraRolesActivationMs,
  extraRolesOpen,
  rolesChangeActivationMs,
  rolesChangeOpen,
  assertExtraRoles,
  encodeExtraRoles,
  decodeExtraRoles,
  rolesOf,
  isTipId,
  activationMs,
  checkActive,
  checkClaimFresh,
  invitesInLastDay,
  dayInviteLimit,
  isInviteExpired,
  isOpenInvite,
  activeMembers,
  membersAt,
  activeMembership,
  openInvites,
  openInviteFor,
  activeMemberships,
  openInvitesFor,
  memberLimit,
  openInviteLimit,
  resolveParty,
  resolveParties,
};
