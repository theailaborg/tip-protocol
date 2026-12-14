/**
 * @file tests/consensus/org-member-roles-changed.test.js
 * @description ORG_MEMBER_ROLES_CHANGED (node 2.9.26): the organization
 * alone changes an active member's roster roles, through the REAL commit
 * handler. Covers the activation gate (before it every node refuses the tx,
 * as a node without this code does), the org-only signature, replay and
 * order protection (roles_claim), the no-op and removed-member refusals,
 * in-batch conflicts, the strip rule that keeps every unchanged row hashing
 * as before, and the reviewer desk reading the new roles.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

process.env.TIP_ORG_SEATS_ACTIVATION_MS = String(Number.MAX_SAFE_INTEGER);

const path = require("path");
const SHARED = path.resolve(__dirname, "../../../shared");
const SRC = path.resolve(__dirname, "../../src");

const { initCrypto, generateMLDSAKeypair, computeTxId, canonicalJson } = require(path.join(SHARED, "crypto"));
const { TX_TYPES, ORG_MEMBER_STATUS, ORG_MEMBER_ROLES_CHANGE } = require(path.join(SHARED, "constants"));
const { seedAnchorTx } = require(path.join(__dirname, "..", "helpers", "seed-anchor-tx"));
const { initDAG } = require(path.join(SRC, "dag"));
const { initScoring } = require(path.join(SRC, "scoring"));
const { createCommitHandler } = require(path.join(SRC, "consensus", "commit-handler"));
const invitedSchema = require(path.join(SRC, "schemas", "org-member-invited"));
const addedSchema = require(path.join(SRC, "schemas", "org-member-added"));
const removedSchema = require(path.join(SRC, "schemas", "org-member-removed"));
const changedSchema = require(path.join(SRC, "schemas", "org-member-roles-changed"));
const roster = require(path.join(SRC, "schemas", "_org-members"));

beforeAll(async () => { await initCrypto(); });

const NODE_ID = "tip://node/test-roles-changed";
const ORG = "tip://id/GB-400d3636845c06f2";
const ALICE = "tip://id/IN-cbcd2ea94f1f1d49";
const BOB = "tip://id/US-ed1c6dbddac62443";
const BASE_TS = 1767225600000;
const OPENS = BASE_TS + 1_000_000;          // role changes open here in these tests
const BEFORE = OPENS - 10_000;
const AFTER = OPENS + 10_000;
const ENV = "TIP_ORG_MEMBER_ROLES_CHANGE_ACTIVATION_MS";
const ENV_EXTRA = "TIP_ORG_MEMBER_EXTRA_ROLES_ACTIVATION_MS";

let saved;
beforeEach(() => {
  saved = [process.env[ENV], process.env[ENV_EXTRA]];
  process.env[ENV] = String(OPENS);
  process.env[ENV_EXTRA] = "0";
});
afterEach(() => {
  if (saved[0] === undefined) delete process.env[ENV]; else process.env[ENV] = saved[0];
  if (saved[1] === undefined) delete process.env[ENV_EXTRA]; else process.env[ENV_EXTRA] = saved[1];
});

function _setup() {
  const dag = initDAG({ dbPath: ":memory:" });
  const nodeKp = generateMLDSAKeypair();
  const keys = { [ORG]: generateMLDSAKeypair(), [ALICE]: generateMLDSAKeypair(), [BOB]: generateMLDSAKeypair() };
  dag.saveNode({ node_id: NODE_ID, name: "test", public_key: nodeKp.publicKey, status: "active", registered_at: BASE_TS });
  const saveId = (tipId, type) => dag.saveIdentity({
    tip_id: tipId, region: tipId.slice(9, 11), public_key: keys[tipId].publicKey, root_public_key: "00",
    vp_id: "tip://vp/v1", verification_tier: "T1", founding: false, status: "active",
    tip_id_type: type, registered_at: BASE_TS,
    tx_id: seedAnchorTx(dag, "REGISTER_IDENTITY", { tip_id: tipId }),
  });
  saveId(ORG, "organization");
  saveId(ALICE, "personal");
  saveId(BOB, "personal");
  for (const id of [ORG, ALICE, BOB]) dag.setScore(id, 500, 0, BASE_TS);
  const config = { nodeId: NODE_ID, nodeRegisteredId: NODE_ID, nodePrivateKey: nodeKp.privateKey, orgMembersActivationMs: 0 };
  const handler = createCommitHandler({ dag, scoring: initScoring(dag, config), config });
  return { dag, keys, handler };
}

function txOf(ctx, txType, data, signerKey, payload, ts) {
  const body = { tx_type: txType, timestamp: ts, signature: changedSchema.sign(payload, signerKey), prev: [], data };
  body.prev = ctx.dag.prevFor(body.tx_type, body.data);
  body.tx_id = computeTxId(body);
  return body;
}
function inviteTx(ctx, member, ts, role = "author", extra) {
  const data = { org_tip_id: ORG, member_tip_id: member, role, invited_at: ts };
  if (extra) data.extra_roles = extra;
  return txOf(ctx, TX_TYPES.ORG_MEMBER_INVITED, data, ctx.keys[ORG].privateKey,
    invitedSchema.buildSigningPayload(data, { withExtraRoles: true }), ts);
}
function acceptTx(ctx, member, inviteTxId, ts) {
  const data = { org_tip_id: ORG, member_tip_id: member, invite_tx_id: inviteTxId, accepted_at: ts };
  return txOf(ctx, TX_TYPES.ORG_MEMBER_ADDED, data, ctx.keys[member].privateKey, addedSchema.buildSigningPayload(data), ts);
}
function removeTx(ctx, member, addTxId, ts) {
  const data = { org_tip_id: ORG, member_tip_id: member, add_tx_id: addTxId, claimed_at: ts, signer_tip_id: ORG };
  return txOf(ctx, TX_TYPES.ORG_MEMBER_REMOVED, data, ctx.keys[ORG].privateKey, removedSchema.buildSigningPayload(data), ts);
}
// `signer` defaults to the org; `tamper` changes the body after signing.
function changeTx(ctx, member, addTxId, ts, { role = "editor", extra, changedAt = ts, signer = ORG, tamper } = {}) {
  const data = { org_tip_id: ORG, member_tip_id: member, add_tx_id: addTxId, role, changed_at: changedAt };
  if (extra) data.extra_roles = extra;
  const payload = changedSchema.buildSigningPayload(data);
  if (tamper) Object.assign(data, tamper);
  return txOf(ctx, TX_TYPES.ORG_MEMBER_ROLES_CHANGED, data, ctx.keys[signer].privateKey, payload, ts);
}

let round = 0;
const commit = (ctx, txs) => ctx.handler.commitOrderedTxs(txs, ++round);
const canonRows = (dag) => [...dag.iterateCanonicalState()].filter(e => e.table === "org_members").map(e => e.row);
const canonOf = (dag, inviteTxId) => canonRows(dag).find(r => r.invite_tx_id === inviteTxId);

// Alice joins as author at t0; returns the invite and add tx ids.
function join(ctx, member = ALICE, t0 = BEFORE - 100_000, role = "author", extra) {
  const inv = inviteTx(ctx, member, t0, role, extra);
  expect(commit(ctx, [inv])).toMatchObject({ committed: 1 });
  const add = acceptTx(ctx, member, inv.tx_id, t0 + 100);
  expect(commit(ctx, [add])).toMatchObject({ committed: 1 });
  return { invite: inv.tx_id, add: add.tx_id };
}

describe("constants", () => {
  test("mainnet switch-on is 2026-12-15 20:00 UTC", () => {
    expect(ORG_MEMBER_ROLES_CHANGE.ACTIVATION_MS).toBe(Date.UTC(2026, 11, 15, 20, 0, 0));
  });
});

describe("before activation every node refuses it, as a node without this code does", () => {
  test("a valid org-signed change is refused and the row is untouched", () => {
    const ctx = _setup();
    const m = join(ctx);
    const before = canonOf(ctx.dag, m.invite);
    expect(commit(ctx, [changeTx(ctx, ALICE, m.add, BEFORE)])).toMatchObject({ committed: 0 });
    expect(canonOf(ctx.dag, m.invite)).toEqual(before);
    expect(roster.rolesOf(ctx.dag.getOrgMember(m.invite))).toEqual(["author"]);
  });

  test("the API says it is not open yet", () => {
    const ctx = _setup();
    const m = join(ctx);
    const body = { org_tip_id: ORG, member_tip_id: ALICE, add_tx_id: m.add, role: "editor", changed_at: BEFORE, signature: "00" };
    expect(() => changedSchema.validateRequest(body, { dag: ctx.dag, now: BEFORE, activationMs: 0 }))
      .toThrow(expect.objectContaining({ code: "roles_change_not_open", status: 409 }));
  });
});

describe("after activation", () => {
  test("the org changes roles; the row, its roles and its canonical form follow", () => {
    const ctx = _setup();
    const m = join(ctx);
    expect(canonOf(ctx.dag, m.invite)).not.toHaveProperty("roles_claim");
    const tx = changeTx(ctx, ALICE, m.add, AFTER, { role: "editor", extra: ["reviewer"] });
    expect(commit(ctx, [tx])).toMatchObject({ committed: 1 });
    const row = ctx.dag.getOrgMember(m.invite);
    expect(row.status).toBe(ORG_MEMBER_STATUS.ACTIVE);
    expect(roster.rolesOf(row)).toEqual(["editor", "reviewer"]);
    expect(roster.rolesOf(roster.activeMembership(ctx.dag, ORG, ALICE))).toEqual(["editor", "reviewer"]);
    const canon = canonOf(ctx.dag, m.invite);
    expect(canon.role).toBe("editor");
    expect(canon.extra_roles).toBe("reviewer");
    expect(canon.roles_claim).toBe(AFTER);
    // Everything else about the membership is kept.
    expect(canon.add_tx_id).toBe(m.add);
    expect(canon.accepted_at).toBe(BEFORE - 100_000 + 100);
  });

  test("going back to one role strips extra_roles from the canonical row", () => {
    const ctx = _setup();
    const m = join(ctx, ALICE, BEFORE - 100_000, "author", ["editor", "reviewer"]);
    expect(commit(ctx, [changeTx(ctx, ALICE, m.add, AFTER, { role: "contributor" })])).toMatchObject({ committed: 1 });
    const canon = canonOf(ctx.dag, m.invite);
    expect(canon).not.toHaveProperty("extra_roles");
    expect(canon.role).toBe("contributor");
    expect(roster.rolesOf(ctx.dag.getOrgMember(m.invite))).toEqual(["contributor"]);
  });

  test("a row never changed keeps exactly its 2.9.25 canonical fields, so its hash is unchanged", () => {
    const ctx = _setup();
    const m = join(ctx);
    expect(Object.keys(canonOf(ctx.dag, m.invite)).sort()).toEqual([
      "accepted_at", "add_tx_id", "invite_tx_id", "invited_at", "invited_claim", "member_tip_id",
      "org_tip_id", "remove_tx_id", "removed_at", "removed_by", "role", "status",
    ]);
    // A refused change leaves it byte for byte the same.
    const before = canonicalJson(canonOf(ctx.dag, m.invite));
    commit(ctx, [changeTx(ctx, ALICE, m.add, AFTER, { role: "author" })]);
    expect(canonicalJson(canonOf(ctx.dag, m.invite))).toBe(before);
  });

  test("a member's own signature is refused: only the organization changes roles", () => {
    const ctx = _setup();
    const m = join(ctx);
    expect(commit(ctx, [changeTx(ctx, ALICE, m.add, AFTER, { signer: ALICE })])).toMatchObject({ committed: 0 });
    expect(roster.rolesOf(ctx.dag.getOrgMember(m.invite))).toEqual(["author"]);
  });

  test("roles altered after the org signed fail the signature check", () => {
    const ctx = _setup();
    const m = join(ctx);
    const tx = changeTx(ctx, ALICE, m.add, AFTER, { role: "editor", tamper: { role: "reviewer" } });
    expect(commit(ctx, [tx])).toMatchObject({ committed: 0 });
    const tx2 = changeTx(ctx, ALICE, m.add, AFTER, { role: "editor", tamper: { extra_roles: ["reviewer"] } });
    expect(commit(ctx, [tx2])).toMatchObject({ committed: 0 });
    expect(roster.rolesOf(ctx.dag.getOrgMember(m.invite))).toEqual(["author"]);
  });

  test("an older signed change can never undo a newer one", () => {
    const ctx = _setup();
    const m = join(ctx);
    const first = changeTx(ctx, ALICE, m.add, AFTER, { role: "editor" });
    const second = changeTx(ctx, ALICE, m.add, AFTER + 5_000, { role: "reviewer" });
    expect(commit(ctx, [first])).toMatchObject({ committed: 1 });
    expect(commit(ctx, [second])).toMatchObject({ committed: 1 });
    // Someone re-relays the first signed body inside a new tx stamp.
    const replay = changeTx(ctx, ALICE, m.add, AFTER + 6_000, { role: "editor", changedAt: AFTER });
    expect(commit(ctx, [replay])).toMatchObject({ committed: 0 });
    expect(roster.rolesOf(ctx.dag.getOrgMember(m.invite))).toEqual(["reviewer"]);
  });

  test("an expired signature is refused", () => {
    const ctx = _setup();
    const m = join(ctx);
    const stale = changeTx(ctx, ALICE, m.add, AFTER + 16 * 60_000, { changedAt: AFTER });
    expect(commit(ctx, [stale])).toMatchObject({ committed: 0 });
  });

  test("a change to the same roles is refused", () => {
    const ctx = _setup();
    const m = join(ctx);
    expect(commit(ctx, [changeTx(ctx, ALICE, m.add, AFTER, { role: "author" })])).toMatchObject({ committed: 0 });
    const r = changedSchema.checkChange(
      { org_tip_id: ORG, member_tip_id: ALICE, add_tx_id: m.add, role: "author", changed_at: AFTER }, ctx.dag, AFTER);
    expect(r).toMatchObject({ ok: false, code: "roles_unchanged" });
  });

  test("a removed member, an unknown membership and a mismatched member are refused", () => {
    const ctx = _setup();
    const m = join(ctx);
    expect(commit(ctx, [removeTx(ctx, ALICE, m.add, AFTER - 1_000)])).toMatchObject({ committed: 1 });
    expect(commit(ctx, [changeTx(ctx, ALICE, m.add, AFTER)])).toMatchObject({ committed: 0 });
    const ctx2 = _setup();
    const m2 = join(ctx2);
    expect(commit(ctx2, [changeTx(ctx2, ALICE, "no-such-add", AFTER)])).toMatchObject({ committed: 0 });
    expect(commit(ctx2, [changeTx(ctx2, BOB, m2.add, AFTER)])).toMatchObject({ committed: 0 });
    expect(roster.rolesOf(ctx2.dag.getOrgMember(m2.invite))).toEqual(["author"]);
  });

  test("one change per membership per batch; none after its removal in the same batch", () => {
    const ctx = _setup();
    const m = join(ctx);
    const a = changeTx(ctx, ALICE, m.add, AFTER, { role: "editor" });
    const b = changeTx(ctx, ALICE, m.add, AFTER + 1, { role: "reviewer" });
    expect(commit(ctx, [a, b])).toMatchObject({ committed: 1 });
    expect(roster.rolesOf(ctx.dag.getOrgMember(m.invite))).toEqual(["editor"]);

    const ctx2 = _setup();
    const m2 = join(ctx2);
    const rem = removeTx(ctx2, ALICE, m2.add, AFTER);
    const chg = changeTx(ctx2, ALICE, m2.add, AFTER + 1);
    expect(commit(ctx2, [rem, chg])).toMatchObject({ committed: 1 });
    expect(ctx2.dag.getOrgMember(m2.invite).status).toBe(ORG_MEMBER_STATUS.REMOVED);
    expect(roster.rolesOf(ctx2.dag.getOrgMember(m2.invite))).toEqual(["author"]);
  });

  test("a change then a removal in one batch both land, in that order", () => {
    const ctx = _setup();
    const m = join(ctx);
    const chg = changeTx(ctx, ALICE, m.add, AFTER);
    const rem = removeTx(ctx, ALICE, m.add, AFTER + 1);
    expect(commit(ctx, [chg, rem])).toMatchObject({ committed: 2 });
    const row = ctx.dag.getOrgMember(m.invite);
    expect(row.status).toBe(ORG_MEMBER_STATUS.REMOVED);
    expect(row.role).toBe("editor");
  });

  test("the reviewer desk reads the new roles: added reviewer counts, removed reviewer does not", () => {
    const ctx = _setup();
    const m = join(ctx);
    commit(ctx, [changeTx(ctx, ALICE, m.add, AFTER, { role: "author", extra: ["reviewer"] })]);
    expect(roster.rolesOf(roster.activeMembership(ctx.dag, ORG, ALICE))).toContain("reviewer");
    commit(ctx, [changeTx(ctx, ALICE, m.add, AFTER + 5_000, { role: "author" })]);
    expect(roster.rolesOf(roster.activeMembership(ctx.dag, ORG, ALICE))).not.toContain("reviewer");
  });

  test("the row survives a canonical round trip (snapshot sync) unchanged", () => {
    const src = _setup();
    const m = join(src);
    commit(src, [changeTx(src, ALICE, m.add, AFTER, { role: "editor", extra: ["reviewer"] })]);
    const dst = initDAG({ dbPath: ":memory:" });
    for (const row of canonRows(src.dag)) dst.saveOrgMember(row);
    expect(canonRows(dst)).toEqual(canonRows(src.dag));
    expect(changedSchema.checkChange(
      { org_tip_id: ORG, member_tip_id: ALICE, add_tx_id: m.add, role: "author", changed_at: AFTER },
      dst, AFTER + 1,
    )).toMatchObject({ ok: false, code: "roles_change_stale" });
  });
});

describe("signed bytes, frozen", () => {
  test("the org signs exactly these bytes", () => {
    const data = { org_tip_id: "tip://id/GB-org", member_tip_id: "tip://id/IN-member", add_tx_id: "add-deadbeef", role: "editor", changed_at: 1767225600000 };
    expect(canonicalJson(changedSchema.buildSigningPayload(data))).toBe(
      "{\"add_tx_id\":\"add-deadbeef\",\"changed_at\":1767225600000,\"member_tip_id\":\"tip://id/IN-member\",\"org_tip_id\":\"tip://id/GB-org\",\"role\":\"editor\"}",
    );
    expect(canonicalJson(changedSchema.buildSigningPayload({ ...data, extra_roles: ["reviewer", "correspondent"] }))).toBe(
      "{\"add_tx_id\":\"add-deadbeef\",\"changed_at\":1767225600000,\"extra_roles\":[\"reviewer\",\"correspondent\"],\"member_tip_id\":\"tip://id/IN-member\",\"org_tip_id\":\"tip://id/GB-org\",\"role\":\"editor\"}",
    );
  });

  test.each([
    ["empty", []],
    ["repeats role", ["editor"]],
    ["out of order", ["correspondent", "reviewer"]],
    ["unknown role", ["owner"]],
  ])("refuses extra_roles that are %s", (_name, extra) => {
    expect(() => changedSchema.buildSigningPayload({
      org_tip_id: ORG, member_tip_id: ALICE, add_tx_id: "x", role: "editor", changed_at: AFTER, extra_roles: extra,
    })).toThrow(expect.objectContaining({ code: "extra_roles_invalid" }));
  });

  test("refuses an unknown main role and the org as its own member", () => {
    expect(() => changedSchema.buildSigningPayload({ org_tip_id: ORG, member_tip_id: ALICE, add_tx_id: "x", role: "owner", changed_at: AFTER }))
      .toThrow(expect.objectContaining({ code: "role_invalid" }));
    expect(() => changedSchema.buildSigningPayload({ org_tip_id: ORG, member_tip_id: ORG, add_tx_id: "x", role: "editor", changed_at: AFTER }))
      .toThrow(expect.objectContaining({ code: "member_is_org" }));
  });
});
