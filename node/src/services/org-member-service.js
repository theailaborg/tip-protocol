"use strict";

const { nowMs } = require("../../../shared/time");
const { TX_TYPES, ORG_MEMBERS, ORG_MEMBER_STATUS, ORG_MEMBER_ROLES } = require("../../../shared/constants");
const invitedSchema = require("../schemas/org-member-invited");
const cancelledSchema = require("../schemas/org-member-invite-cancelled");
const addedSchema = require("../schemas/org-member-added");
const removedSchema = require("../schemas/org-member-removed");
const rolesChangedSchema = require("../schemas/org-member-roles-changed");
const roster = require("../schemas/_org-members");
const { schemaError } = require("../schemas/_common");
const { validateTransaction } = require("../validators/tx-validator");
const { withTxId } = require("./helpers");
const { log } = require("../logger");

// Public view of a roster row. Signatures stay on the three txs.
function _view(row) {
  return {
    invite_tx_id: row.invite_tx_id,
    org_tip_id: row.org_tip_id,
    member_tip_id: row.member_tip_id,
    role: row.role,
    extra_roles: roster.decodeExtraRoles(row.extra_roles),
    roles: roster.rolesOf(row),
    status: row.status,
    invited_at: row.invited_at,
    accepted_at: row.accepted_at ?? null,
    add_tx_id: row.add_tx_id ?? null,
    removed_at: row.removed_at ?? null,
    remove_tx_id: row.remove_tx_id ?? null,
    removed_by: row.removed_by ?? null,
    roles_changed_at: row.roles_claim != null ? Number(row.roles_claim) : null,
  };
}

function createOrgMemberService({ dag, config, submitTx, seatAllowance }) {
  const deps = () => ({
    dag,
    activationMs: config && config.orgMembersActivationMs,
    rolesChangeActivationMs: config && config.orgMemberRolesChangeActivationMs,
  });

  // Seats the org may fill right now: the operator's allowance (free limit
  // without a plan or a billing service), never above the consensus ceiling.
  async function _seats(orgTipId) {
    const allowance = seatAllowance
      ? await seatAllowance.allowanceFor(orgTipId)
      : { limit: ORG_MEMBERS.FREE_MEMBER_LIMIT, plan: "free", upgrade_url: null };
    const limit = Math.min(allowance.limit, roster.memberLimit(dag, orgTipId, nowMs()));
    return { ...allowance, limit };
  }

  // Relayed but not yet committed, per org: the committed rows cannot see
  // them, so several people accepting at once would each find a free seat
  // and all commit (consensus only enforces its own ceiling). Entries leave
  // once the row is on the DAG, or after PENDING_HOLD_MS if it never lands.
  const PENDING_HOLD_MS = 120 * 1000;
  const pending = new Map();   // org -> Map("add:<member>" | "inv:<member>" -> relayed at)
  function _held(orgTipId, kind) {
    const m = pending.get(orgTipId);
    if (!m) return 0;
    const now = nowMs();
    const active = new Set(roster.activeMembers(dag, orgTipId).map(r => r.member_tip_id));
    const open = new Set(roster.openInvites(dag, orgTipId, now).map(r => r.member_tip_id));
    let n = 0;
    for (const [key, at] of m) {
      const member = key.slice(4);
      const landed = key.startsWith("add:") ? active.has(member) : (open.has(member) || active.has(member));
      if (landed || now - at > PENDING_HOLD_MS) { m.delete(key); continue; }
      if (key.startsWith(kind + ":")) n++;
    }
    if (!m.size) pending.delete(orgTipId);
    return n;
  }
  function _hold(orgTipId, kind, memberTipId) {
    if (!pending.has(orgTipId)) pending.set(orgTipId, new Map());
    pending.get(orgTipId).set(`${kind}:${memberTipId}`, nowMs());
  }

  // One admission at a time per org, from the seat check through the relay,
  // so the await on the billing service cannot interleave two decisions.
  const locks = new Map();
  function _serial(orgTipId, fn) {
    const prev = locks.get(orgTipId) || Promise.resolve();
    const run = prev.then(fn, fn);
    const tail = run.catch(() => {});
    locks.set(orgTipId, tail);
    tail.then(() => { if (locks.get(orgTipId) === tail) locks.delete(orgTipId); });
    return run;
  }

  // Operator policy at the API: consensus would accept up to its ceiling, so
  // the plan limit is checked here, before the tx is relayed. Counts include
  // this node's relayed-but-uncommitted acceptances and invites.
  async function _admit(orgTipId, { opening }) {
    const seats = await _seats(orgTipId);
    const details = { limit: seats.limit, plan: seats.plan, upgrade_url: seats.upgrade_url };
    if (roster.activeMembers(dag, orgTipId).length + _held(orgTipId, "add") >= seats.limit) {
      throw schemaError(409, `Organization has no free seat (limit ${seats.limit})`, "member_limit_reached", details);
    }
    if (opening) {
      const openCap = Math.min(seats.limit * ORG_MEMBERS.OPEN_INVITE_MULTIPLIER, ORG_MEMBERS.MAX_OPEN_INVITES);
      if (roster.openInvites(dag, orgTipId, nowMs()).length + _held(orgTipId, "inv") >= openCap) {
        throw schemaError(409, `Organization has too many open invites (limit ${openCap})`, "invite_limit_reached", details);
      }
    }
  }

  // All three flows are SUBJECT-signed relays: the client signed the
  // canonical body, the signature becomes tx.signature, the node adds
  // only the envelope (same shape as UNLINK_PLATFORM).
  function _submit(txType, data, signature) {
    const tx = withTxId({ tx_type: txType, timestamp: nowMs(), data, signature }, dag);
    const validation = validateTransaction(tx, dag, { skipPrevCheck: true });
    if (!validation.valid) {
      throw schemaError(400, validation.errors.join("; "), "tx_validation_failed");
    }
    submitTx(tx);
    return tx;
  }

  async function invite({ urlTipId, body }) {
    return _serial(body && body.org_tip_id, () => _invite({ urlTipId, body }));
  }
  async function _invite({ urlTipId, body }) {
    invitedSchema.validateRequest(body, { ...deps(), urlTipId });
    await _admit(body.org_tip_id, { opening: true });
    const tx = _submit(TX_TYPES.ORG_MEMBER_INVITED, {
      org_tip_id: body.org_tip_id,
      member_tip_id: body.member_tip_id,
      role: body.role,
      // Absent, never [], when there is one role (strip rule).
      ...(body.extra_roles != null ? { extra_roles: [...body.extra_roles] } : {}),
      invited_at: body.invited_at,
    }, body.signature);
    _hold(body.org_tip_id, "inv", body.member_tip_id);
    const roles = [body.role, ...(body.extra_roles || [])];
    log.info(`Org member invited: ${body.org_tip_id} -> ${body.member_tip_id} (${roles.join(", ")})`);
    return {
      org_tip_id: body.org_tip_id, member_tip_id: body.member_tip_id, role: body.role,
      extra_roles: body.extra_roles ? [...body.extra_roles] : [], roles,
      invite_tx_id: tx.tx_id, invited_at: body.invited_at, proposed_at: tx.timestamp, confirmation: "proposed",
    };
  }

  function cancelInvite({ urlTipId, body }) {
    cancelledSchema.validateRequest(body, { ...deps(), urlTipId });
    const tx = _submit(TX_TYPES.ORG_MEMBER_INVITE_CANCELLED, {
      org_tip_id: body.org_tip_id,
      member_tip_id: body.member_tip_id,
      invite_tx_id: body.invite_tx_id,
      claimed_at: body.claimed_at,
      signer_tip_id: body.signer_tip_id,
    }, body.signature);
    log.info(`Org member invite cancelled: ${body.org_tip_id} -> ${body.member_tip_id} by ${body.signer_tip_id}`);
    return {
      org_tip_id: body.org_tip_id, member_tip_id: body.member_tip_id,
      invite_tx_id: body.invite_tx_id, cancel_tx_id: tx.tx_id, claimed_at: body.claimed_at, proposed_at: tx.timestamp,
      confirmation: "proposed",
    };
  }

  async function accept({ urlTipId, body }) {
    return _serial(body && body.org_tip_id, () => _accept({ urlTipId, body }));
  }
  async function _accept({ urlTipId, body }) {
    addedSchema.validateRequest(body, { ...deps(), urlTipId });
    await _admit(body.org_tip_id, { opening: false });
    const tx = _submit(TX_TYPES.ORG_MEMBER_ADDED, {
      org_tip_id: body.org_tip_id,
      member_tip_id: body.member_tip_id,
      invite_tx_id: body.invite_tx_id,
      accepted_at: body.accepted_at,
    }, body.signature);
    _hold(body.org_tip_id, "add", body.member_tip_id);
    log.info(`Org member accepted: ${body.member_tip_id} joined ${body.org_tip_id}`);
    return {
      org_tip_id: body.org_tip_id, member_tip_id: body.member_tip_id,
      invite_tx_id: body.invite_tx_id, add_tx_id: tx.tx_id, accepted_at: body.accepted_at, proposed_at: tx.timestamp,
      confirmation: "proposed",
    };
  }

  function remove({ urlTipId, body }) {
    removedSchema.validateRequest(body, { ...deps(), urlTipId });
    const tx = _submit(TX_TYPES.ORG_MEMBER_REMOVED, {
      org_tip_id: body.org_tip_id,
      member_tip_id: body.member_tip_id,
      add_tx_id: body.add_tx_id,
      claimed_at: body.claimed_at,
      signer_tip_id: body.signer_tip_id,
    }, body.signature);
    log.info(`Org member removed: ${body.member_tip_id} from ${body.org_tip_id} by ${body.signer_tip_id}`);
    return {
      org_tip_id: body.org_tip_id, member_tip_id: body.member_tip_id,
      add_tx_id: body.add_tx_id, remove_tx_id: tx.tx_id, claimed_at: body.claimed_at, proposed_at: tx.timestamp,
      confirmation: "proposed",
    };
  }

  // The organization alone changes an active member's roles (2.9.26).
  function changeRoles({ urlTipId, body }) {
    rolesChangedSchema.validateRequest(body, { ...deps(), urlTipId });
    const tx = _submit(TX_TYPES.ORG_MEMBER_ROLES_CHANGED, {
      org_tip_id: body.org_tip_id,
      member_tip_id: body.member_tip_id,
      add_tx_id: body.add_tx_id,
      role: body.role,
      // Absent, never [], when there is one role (strip rule).
      ...(body.extra_roles != null ? { extra_roles: [...body.extra_roles] } : {}),
      changed_at: body.changed_at,
    }, body.signature);
    const roles = [body.role, ...(body.extra_roles || [])];
    log.info(`Org member roles changed: ${body.member_tip_id} in ${body.org_tip_id} -> ${roles.join(", ")}`);
    return {
      org_tip_id: body.org_tip_id, member_tip_id: body.member_tip_id, add_tx_id: body.add_tx_id,
      role: body.role, extra_roles: body.extra_roles ? [...body.extra_roles] : [], roles,
      roles_tx_id: tx.tx_id, changed_at: body.changed_at, proposed_at: tx.timestamp, confirmation: "proposed",
    };
  }

  const PAGE_MAX = 500;
  // Optional ?limit=1..PAGE_MAX&offset=0..: each list comes back as that window,
  // with totals in `page`. Without limit the whole roster comes back, as before.
  function _pageOf(query) {
    if (query.limit === undefined && query.offset === undefined) return null;
    const limit = Number(query.limit);
    const offset = query.offset === undefined ? 0 : Number(query.offset);
    if (!Number.isInteger(limit) || limit < 1 || limit > PAGE_MAX || !Number.isInteger(offset) || offset < 0) {
      throw schemaError(400, `limit must be 1 to ${PAGE_MAX} and offset 0 or more`, "invalid_page");
    }
    return { limit, offset };
  }

  // GET /identity/:org/members: active roster plus open invites; ?include=removed adds history.
  async function listMembers(orgTipId, query = {}) {
    if (!dag.getIdentity(orgTipId)) throw schemaError(404, "TIP-ID not found", "tip_id_not_found");
    const page = _pageOf(query);
    const now = nowMs();
    const rows = dag.getOrgMembersByOrg(orgTipId) || [];
    const includeRemoved = String(query.include || "").split(",").includes("removed");
    const lists = {
      members: rows.filter(r => r.status === ORG_MEMBER_STATUS.ACTIVE),
      pending_invites: rows.filter(r => roster.isOpenInvite(r, now)),
      ...(includeRemoved ? {
        removed: rows.filter(r => r.status === ORG_MEMBER_STATUS.REMOVED),
        cancelled: rows.filter(r => r.status === ORG_MEMBER_STATUS.CANCELLED),
      } : {}),
    };
    const out = {
      org_tip_id: orgTipId, ...(await _seatsView(orgTipId)), roles: ORG_MEMBER_ROLES,
      // From this time an organization may change a member's roles (2.9.26).
      roles_change_from_ms: roster.rolesChangeActivationMs(deps()),
    };
    const totals = {};
    for (const [key, list] of Object.entries(lists)) {
      totals[`${key}_total`] = list.length;
      out[key] = (page ? list.slice(page.offset, page.offset + page.limit) : list).map(_view);
    }
    if (page) out.page = { limit: page.limit, offset: page.offset, ...totals };
    return out;
  }

  async function _seatsView(orgTipId) {
    const seats = await _seats(orgTipId);
    return { limit: seats.limit, plan: seats.plan, upgrade_url: seats.upgrade_url };
  }

  // GET /identity/:member/invites: open invites addressed to a person.
  function listInvites(memberTipId) {
    if (!dag.getIdentity(memberTipId)) throw schemaError(404, "TIP-ID not found", "tip_id_not_found");
    return {
      member_tip_id: memberTipId,
      invites: roster.openInvitesFor(dag, memberTipId, nowMs()).map(_view),
    };
  }

  // GET /identity/:member/memberships: organizations a person is active in.
  function listMemberships(memberTipId) {
    if (!dag.getIdentity(memberTipId)) throw schemaError(404, "TIP-ID not found", "tip_id_not_found");
    return {
      member_tip_id: memberTipId,
      memberships: roster.activeMemberships(dag, memberTipId).map(_view),
    };
  }

  return { invite, cancelInvite, accept, remove, changeRoles, listMembers, listInvites, listMemberships };
}

module.exports = { createOrgMemberService };
