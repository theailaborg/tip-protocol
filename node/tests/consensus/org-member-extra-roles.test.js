/**
 * @file tests/consensus/org-member-extra-roles.test.js
 * @description A team member with more than one roster role: optional
 * signed `extra_roles` on ORG_MEMBER_INVITED, through the REAL commit
 * handler. Covers the activation gate on both sides (before it every node
 * must behave exactly as a node without this code), the signature binding
 * after it, the strip rule that keeps every one-role row hashing as before,
 * and the reviewer desk reading any of a member's roles.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

process.env.TIP_ORG_SEATS_ACTIVATION_MS = String(Number.MAX_SAFE_INTEGER);

const path = require("path");
const SHARED = path.resolve(__dirname, "../../../shared");
const SRC = path.resolve(__dirname, "../../src");

const { initCrypto, generateMLDSAKeypair, computeTxId } = require(path.join(SHARED, "crypto"));
const { TX_TYPES, ORG_MEMBER_STATUS, ORG_MEMBER_EXTRA_ROLES } = require(path.join(SHARED, "constants"));
const { seedAnchorTx } = require(path.join(__dirname, "..", "helpers", "seed-anchor-tx"));
const { initDAG } = require(path.join(SRC, "dag"));
const { initScoring } = require(path.join(SRC, "scoring"));
const { createCommitHandler } = require(path.join(SRC, "consensus", "commit-handler"));
const invitedSchema = require(path.join(SRC, "schemas", "org-member-invited"));
const addedSchema = require(path.join(SRC, "schemas", "org-member-added"));
const roster = require(path.join(SRC, "schemas", "_org-members"));

beforeAll(async () => { await initCrypto(); });

const NODE_ID = "tip://node/test-extra-roles";
const ORG = "tip://id/GB-400d3636845c06f2";
const ALICE = "tip://id/IN-cbcd2ea94f1f1d49";
const BOB = "tip://id/US-ed1c6dbddac62443";
const BASE_TS = 1767225600000;
const OPENS = BASE_TS + 1_000_000;          // extra roles open here in these tests
const BEFORE = OPENS - 10_000;
const AFTER = OPENS + 10_000;
const ENV = "TIP_ORG_MEMBER_EXTRA_ROLES_ACTIVATION_MS";

let savedEnv;
beforeEach(() => { savedEnv = process.env[ENV]; process.env[ENV] = String(OPENS); });
afterEach(() => { if (savedEnv === undefined) delete process.env[ENV]; else process.env[ENV] = savedEnv; });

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

// `signExtra` decides what the org's key covers: true signs the five-field
// body (a client after activation), false the original four fields (every
// node before activation, and a relayer stuffing an unsigned field).
function inviteTx(ctx, member, ts, { role = "author", extra, signExtra = extra !== undefined } = {}) {
  const data = { org_tip_id: ORG, member_tip_id: member, role, invited_at: ts };
  if (extra !== undefined) data.extra_roles = extra;
  const payload = invitedSchema.buildSigningPayload(data, { withExtraRoles: signExtra });
  const body = {
    tx_type: TX_TYPES.ORG_MEMBER_INVITED, timestamp: ts,
    signature: invitedSchema.sign(payload, ctx.keys[ORG].privateKey), prev: [], data,
  };
  body.prev = ctx.dag.prevFor(body.tx_type, body.data);
  body.tx_id = computeTxId(body);
  return body;
}
function acceptTx(ctx, member, inviteTxId, ts) {
  const data = { org_tip_id: ORG, member_tip_id: member, invite_tx_id: inviteTxId, accepted_at: ts };
  const body = {
    tx_type: TX_TYPES.ORG_MEMBER_ADDED, timestamp: ts,
    signature: addedSchema.sign(addedSchema.buildSigningPayload(data), ctx.keys[member].privateKey), prev: [], data,
  };
  body.prev = ctx.dag.prevFor(body.tx_type, body.data);
  body.tx_id = computeTxId(body);
  return body;
}

let round = 0;
const commit = (ctx, txs) => ctx.handler.commitOrderedTxs(txs, ++round);
const canonRows = (dag) => [...dag.iterateCanonicalState()].filter(e => e.table === "org_members").map(e => e.row);

describe("constants", () => {
  test("a member can hold every roster role: one role plus at most four extras", () => {
    expect(ORG_MEMBER_EXTRA_ROLES.MAX).toBe(4);
    expect(Number.isFinite(ORG_MEMBER_EXTRA_ROLES.ACTIVATION_MS)).toBe(true);
  });
});

describe("before activation every node behaves as a node without this code", () => {
  test("a one-role invite commits and its canonical row has no extra_roles key", () => {
    const ctx = _setup();
    const tx = inviteTx(ctx, ALICE, BEFORE);
    expect(commit(ctx, [tx])).toMatchObject({ committed: 1 });
    const [row] = canonRows(ctx.dag);
    expect(row).not.toHaveProperty("extra_roles");
    expect(row.role).toBe("author");
  });

  test("an unsigned extra_roles stuffed onto a valid invite is ignored, not rejected, and never stored", () => {
    const ctx = _setup();
    const tx = inviteTx(ctx, ALICE, BEFORE, { extra: ["editor"], signExtra: false });
    expect(commit(ctx, [tx])).toMatchObject({ committed: 1 });
    const row = ctx.dag.getOrgMember(tx.tx_id);
    expect(row.extra_roles == null).toBe(true);
    expect(canonRows(ctx.dag)[0]).not.toHaveProperty("extra_roles");
  });

  test("an invite whose signature covers extra_roles is refused, as an older node refuses it", () => {
    const ctx = _setup();
    const tx = inviteTx(ctx, ALICE, BEFORE, { extra: ["editor"], signExtra: true });
    expect(commit(ctx, [tx])).toMatchObject({ committed: 0 });
    expect(canonRows(ctx.dag)).toHaveLength(0);
  });

  test("the API says so instead of dropping the extra roles", () => {
    const ctx = _setup();
    const body = { org_tip_id: ORG, member_tip_id: ALICE, role: "author", extra_roles: ["editor"], invited_at: BEFORE, signature: "00" };
    expect(() => invitedSchema.validateRequest(body, { now: BEFORE, activationMs: 0 }))
      .toThrow(expect.objectContaining({ code: "extra_roles_not_open", status: 409 }));
  });
});

describe("after activation", () => {
  test("extra roles are signed, stored and carried through acceptance", () => {
    const one = _setup();
    const many = _setup();
    const a = inviteTx(one, ALICE, AFTER);
    const b = inviteTx(many, ALICE, AFTER, { extra: ["editor", "reviewer"] });
    expect(commit(one, [a])).toMatchObject({ committed: 1 });
    expect(commit(many, [b])).toMatchObject({ committed: 1 });

    const row = many.dag.getOrgMember(b.tx_id);
    expect(row.extra_roles).toBe("editor,reviewer");
    expect(roster.rolesOf(row)).toEqual(["author", "editor", "reviewer"]);
    expect(canonRows(one.dag)[0]).not.toHaveProperty("extra_roles");
    expect(canonRows(many.dag)[0].extra_roles).toBe("editor,reviewer");

    expect(commit(many, [acceptTx(many, ALICE, b.tx_id, AFTER + 100)])).toMatchObject({ committed: 1 });
    const active = many.dag.getOrgMember(b.tx_id);
    expect(active.status).toBe(ORG_MEMBER_STATUS.ACTIVE);
    expect(roster.rolesOf(roster.activeMembership(many.dag, ORG, ALICE))).toEqual(["author", "editor", "reviewer"]);

  });

  test("an extra_roles the org did not sign fails the signature check", () => {
    const ctx = _setup();
    const tx = inviteTx(ctx, ALICE, AFTER, { extra: ["editor"], signExtra: false });
    expect(commit(ctx, [tx])).toMatchObject({ committed: 0 });
  });

  test.each([
    ["empty", []],
    ["repeats role", ["author"]],
    ["out of order", ["reviewer", "editor"]],
    ["duplicate", ["editor", "editor"]],
    ["unknown role", ["owner"]],
    ["not strings", [1]],
    ["too many", ["editor", "contributor", "reviewer", "correspondent", "author"]],
  ])("refuses extra_roles that are %s", (_name, extra) => {
    expect(() => invitedSchema.buildSigningPayload(
      { org_tip_id: ORG, member_tip_id: ALICE, role: "author", invited_at: AFTER, extra_roles: extra },
      { withExtraRoles: true },
    )).toThrow(expect.objectContaining({ code: "extra_roles_invalid" }));
  });

  test("all five roles fit: one role and four extras", () => {
    const ctx = _setup();
    const tx = inviteTx(ctx, ALICE, AFTER, { role: "author", extra: ["editor", "contributor", "reviewer", "correspondent"] });
    expect(commit(ctx, [tx])).toMatchObject({ committed: 1 });
    expect(roster.rolesOf(ctx.dag.getOrgMember(tx.tx_id))).toHaveLength(5);
  });

  test("the row survives a canonical round trip (snapshot sync) unchanged", () => {
    const src = _setup();
    const tx = inviteTx(src, ALICE, AFTER, { extra: ["reviewer"] });
    commit(src, [tx]);
    const dst = initDAG({ dbPath: ":memory:" });
    for (const row of canonRows(src.dag)) dst.saveOrgMember(row);
    expect(canonRows(dst)).toEqual(canonRows(src.dag));
  });
});

describe("signed bytes, frozen", () => {
  const { canonicalJson } = require(path.join(SHARED, "crypto"));
  const VECTORS = require(path.join(__dirname, "..", "fixtures", "signing-canonical-vectors.json"));
  const base = VECTORS["ORG_MEMBER_INVITED:base"];
  const contractAt = (ts, data) => invitedSchema.getSignatureContract({ tx_type: TX_TYPES.ORG_MEMBER_INVITED, timestamp: ts, data });

  test("a one-role invite signs the frozen base bytes before and after activation", () => {
    expect(canonicalJson(contractAt(BEFORE, base.data).buildSigningPayload(base.data))).toBe(base.canonical);
    expect(canonicalJson(contractAt(AFTER, base.data).buildSigningPayload(base.data))).toBe(base.canonical);
  });

  test("before activation an extra_roles field is outside the signed bytes", () => {
    const data = { ...base.data, extra_roles: ["editor"] };
    expect(canonicalJson(contractAt(BEFORE, data).buildSigningPayload(data))).toBe(base.canonical);
  });

  test("after activation it is signed, in this exact form", () => {
    const data = { ...base.data, extra_roles: ["editor", "reviewer"] };
    expect(canonicalJson(contractAt(AFTER, data).buildSigningPayload(data))).toBe(
      "{\"extra_roles\":[\"editor\",\"reviewer\"],\"invited_at\":1767225600000,\"member_tip_id\":\"tip://id/IN-member\",\"org_tip_id\":\"tip://id/GB-org\",\"role\":\"author\"}",
    );
  });
});

describe("rolesOf", () => {
  test("reads role first, then the stored extras", () => {
    expect(roster.rolesOf({ role: "reviewer" })).toEqual(["reviewer"]);
    expect(roster.rolesOf({ role: "author", extra_roles: null })).toEqual(["author"]);
    expect(roster.rolesOf({ role: "author", extra_roles: "editor,reviewer" })).toEqual(["author", "editor", "reviewer"]);
    expect(roster.rolesOf(null)).toEqual([]);
  });
});
