/**
 * @file tests/consensus/org-seats-v2.test.js
 * @description The second seat-ceiling step: 1 member before
 * ORG_MEMBERS.SEATS_ACTIVATION_MS, MAX_MEMBER_LIMIT (250) from it, and
 * SEATS_V2_MAX_MEMBER_LIMIT (25,000) from SEATS_V2_ACTIVATION_MS, decided by
 * the tx timestamp. Invites are capped at MAX_INVITES_PER_DAY and
 * MAX_OPEN_INVITES on top of the multipliers, which only binds above 250.
 */
"use strict";

// Both steps in the past, so the API (which uses the clock) runs under 25,000.
// Must be set before _org-members loads.
const V1 = 1_000_000_000_000;
const V2 = 1_500_000_000_000;
process.env.TIP_ORG_SEATS_ACTIVATION_MS = String(V1);
process.env.TIP_ORG_SEATS_V2_ACTIVATION_MS = String(V2);

const path = require("path");
const SHARED = path.resolve(__dirname, "../../../shared");
const SRC = path.resolve(__dirname, "../../src");

const { initCrypto, generateMLDSAKeypair } = require(path.join(SHARED, "crypto"));
const { nowMs } = require(path.join(SHARED, "time"));
const { ORG_MEMBERS, ORG_MEMBER_STATUS } = require(path.join(SHARED, "constants"));
const { seedAnchorTx } = require(path.join(__dirname, "..", "helpers", "seed-anchor-tx"));
const { initDAG } = require(path.join(SRC, "dag"));
const { initScoring } = require(path.join(SRC, "scoring"));
const { createCommitHandler } = require(path.join(SRC, "consensus", "commit-handler"));
const { createOrgMemberService } = require(path.join(SRC, "services", "org-member-service"));
const roster = require(path.join(SRC, "schemas", "_org-members"));
const invitedSchema = require(path.join(SRC, "schemas", "org-member-invited"));
const addedSchema = require(path.join(SRC, "schemas", "org-member-added"));

beforeAll(async () => { await initCrypto(); });
afterEach(() => { jest.restoreAllMocks(); });

const NODE_ID = "tip://node/test-org-seats-v2";
const ORG = "tip://id/GB-500d3636845c06f2";
const PEOPLE = Array.from({ length: 3 }, (_, i) => `tip://id/IN-${String(i + 1).padStart(16, "b")}`);
const BASE_TS = 1767225600000;

let round = 0;
let ts = nowMs() - 300_000;
const next = () => (ts += 1000);

function setup({ seatAllowance } = {}) {
  const dag = initDAG({ dbPath: ":memory:" });
  const nodeKp = generateMLDSAKeypair();
  const keys = {};
  for (const id of [ORG, ...PEOPLE]) keys[id] = generateMLDSAKeypair();
  dag.saveNode({ node_id: NODE_ID, name: "test", public_key: nodeKp.publicKey, status: "active", registered_at: BASE_TS });
  for (const id of [ORG, ...PEOPLE]) {
    dag.saveIdentity({
      tip_id: id, region: id.slice(9, 11), public_key: keys[id].publicKey, root_public_key: "00",
      vp_id: "tip://vp/v1", verification_tier: "T1", founding: false, status: "active",
      tip_id_type: id === ORG ? "organization" : "personal", registered_at: BASE_TS,
      tx_id: seedAnchorTx(dag, "REGISTER_IDENTITY", { tip_id: id }),
    });
    dag.setScore(id, 500, 0, BASE_TS);
  }
  const config = { nodeId: NODE_ID, nodeRegisteredId: NODE_ID, nodePrivateKey: nodeKp.privateKey, orgMembersActivationMs: 0 };
  const handler = createCommitHandler({ dag, scoring: initScoring(dag, config), config });
  const submitTx = (tx) => handler.commitOrderedTxs([tx], ++round);
  const service = createOrgMemberService({ dag, config, submitTx, seatAllowance });
  return { dag, keys, service };
}

const signed = (schema, data, key) => ({ ...data, signature: schema.sign(schema.buildSigningPayload(data), key.privateKey) });
const inviteBody = (ctx, member, at) =>
  signed(invitedSchema, { org_tip_id: ORG, member_tip_id: member, role: "author", invited_at: at }, ctx.keys[ORG]);
function fakeAllowance(answer) {
  return { async allowanceFor() { return answer; }, peek() { return answer; } };
}
async function refusal(promise) {
  try { await promise; return null; } catch (e) { return e; }
}
// n active rows of other people, for the seat count only.
const fullTeam = (n) => Array.from({ length: n }, (_, i) =>
  ({ org_tip_id: ORG, member_tip_id: `tip://id/US-${String(i).padStart(16, "0")}`, status: ORG_MEMBER_STATUS.ACTIVE }));

describe("the ceiling steps 1, 250, 25,000 by tx time", () => {
  test("constants carry the new step and the absolute invite caps", () => {
    expect(ORG_MEMBERS.MAX_MEMBER_LIMIT).toBe(250);
    expect(ORG_MEMBERS.SEATS_V2_MAX_MEMBER_LIMIT).toBe(25000);
    expect(ORG_MEMBERS.SEATS_V2_ACTIVATION_MS).toBe(1796054400000); // 2026-11-30 16:00:00 UTC
    expect(ORG_MEMBERS.MAX_INVITES_PER_DAY).toBe(2500);
    expect(ORG_MEMBERS.MAX_OPEN_INVITES).toBe(5000);
  });

  test("each boundary belongs to the later step", () => {
    expect(roster.memberLimit(null, ORG, V1 - 1)).toBe(1);
    expect(roster.memberLimit(null, ORG, V1)).toBe(250);
    expect(roster.memberLimit(null, ORG, V2 - 1)).toBe(250);
    expect(roster.memberLimit(null, ORG, V2)).toBe(25000);
    expect(roster.memberLimit(null, ORG, nowMs())).toBe(25000);
  });

  test("invite caps equal the old multiplied values up to 250 and bind only above it", () => {
    expect(roster.dayInviteLimit(null, ORG, V1 - 1)).toBe(1 * ORG_MEMBERS.INVITES_PER_DAY_MULTIPLIER);
    expect(roster.openInviteLimit(null, ORG, V1 - 1)).toBe(1 * ORG_MEMBERS.OPEN_INVITE_MULTIPLIER);
    expect(roster.dayInviteLimit(null, ORG, V1)).toBe(250 * ORG_MEMBERS.INVITES_PER_DAY_MULTIPLIER);
    expect(roster.openInviteLimit(null, ORG, V1)).toBe(250 * ORG_MEMBERS.OPEN_INVITE_MULTIPLIER);
    expect(roster.dayInviteLimit(null, ORG, V2)).toBe(2500);
    expect(roster.openInviteLimit(null, ORG, V2)).toBe(5000);
  });

  test("a cluster pinned before the first step stays at 1 even after the second step's time", () => {
    jest.isolateModules(() => {
      const before = { v1: process.env.TIP_ORG_SEATS_ACTIVATION_MS, v2: process.env.TIP_ORG_SEATS_V2_ACTIVATION_MS };
      process.env.TIP_ORG_SEATS_ACTIVATION_MS = String(Number.MAX_SAFE_INTEGER);
      process.env.TIP_ORG_SEATS_V2_ACTIVATION_MS = String(V2);
      try {
        const pinned = require(path.join(SRC, "schemas", "_org-members"));
        expect(pinned.memberLimit(null, ORG, nowMs())).toBe(1);
      } finally {
        process.env.TIP_ORG_SEATS_ACTIVATION_MS = before.v1;
        process.env.TIP_ORG_SEATS_V2_ACTIVATION_MS = before.v2;
      }
    });
  });

  test("a malformed second-step override refuses to load", () => {
    jest.isolateModules(() => {
      const before = process.env.TIP_ORG_SEATS_V2_ACTIVATION_MS;
      process.env.TIP_ORG_SEATS_V2_ACTIVATION_MS = "soon";
      try {
        expect(() => require(path.join(SRC, "schemas", "_org-members")))
          .toThrow("TIP_ORG_SEATS_V2_ACTIVATION_MS must be an integer epoch-ms value");
      } finally {
        process.env.TIP_ORG_SEATS_V2_ACTIVATION_MS = before;
      }
    });
  });
});

describe("consensus admits the 251st member only from the second step", () => {
  test("an acceptance with 250 active members fails before V2 and passes from V2", async () => {
    const ctx = setup({ seatAllowance: fakeAllowance({ limit: 25000, plan: "licence", upgrade_url: null }) });
    const inv = await ctx.service.invite({ urlTipId: ORG, body: inviteBody(ctx, PEOPLE[0], next()) });
    jest.spyOn(roster, "activeMembers").mockReturnValue(fullTeam(250));
    const accept = (atMs) => addedSchema.checkAccept(
      { org_tip_id: ORG, member_tip_id: PEOPLE[0], invite_tx_id: inv.invite_tx_id, accepted_at: atMs }, ctx.dag, atMs);
    expect(accept(V2 - 1000)).toMatchObject({ ok: false, code: "member_limit_reached" });
    expect(accept(V2)).toEqual({ ok: true });
  });

  test("a full 25,000 team still refuses the next member", async () => {
    const ctx = setup({ seatAllowance: fakeAllowance({ limit: 25000, plan: "licence", upgrade_url: null }) });
    const inv = await ctx.service.invite({ urlTipId: ORG, body: inviteBody(ctx, PEOPLE[1], next()) });
    jest.spyOn(roster, "activeMembers").mockReturnValue(fullTeam(25000));
    const at = nowMs();
    expect(addedSchema.checkAccept(
      { org_tip_id: ORG, member_tip_id: PEOPLE[1], invite_tx_id: inv.invite_tx_id, accepted_at: at }, ctx.dag, at))
      .toMatchObject({ ok: false, code: "member_limit_reached" });
  });
});

describe("the API follows the new ceiling and the open-invite cap", () => {
  test("a licence allowance of 10,000 is honored in full", async () => {
    const ctx = setup({ seatAllowance: fakeAllowance({ limit: 10000, plan: "licence", upgrade_url: null }) });
    expect(await ctx.service.listMembers(ORG)).toMatchObject({ limit: 10000, plan: "licence" });
  });

  test("an allowance above 25,000 is clamped to the ceiling", async () => {
    const ctx = setup({ seatAllowance: fakeAllowance({ limit: 40000, plan: "licence", upgrade_url: null }) });
    expect(await ctx.service.listMembers(ORG)).toMatchObject({ limit: 25000 });
  });

  test("open invites stop at 5,000 even when the seats would allow 30,000", async () => {
    const ctx = setup({ seatAllowance: fakeAllowance({ limit: 10000, plan: "licence", upgrade_url: null }) });
    jest.spyOn(roster, "openInvites").mockReturnValue(fullTeam(5000).map(r => ({ ...r, status: ORG_MEMBER_STATUS.INVITED })));
    const e = await refusal(ctx.service.invite({ urlTipId: ORG, body: inviteBody(ctx, PEOPLE[2], next()) }));
    expect(e).toMatchObject({ code: "invite_limit_reached" });
    expect(e.error).toContain("limit 5000");
  });

  test("below the cap the API keeps 3 open invites per paid seat (1,000 seats, 3,000 open)", async () => {
    const ctx = setup({ seatAllowance: fakeAllowance({ limit: 1000, plan: "licence", upgrade_url: null }) });
    jest.spyOn(roster, "openInvites").mockReturnValue(fullTeam(3000).map(r => ({ ...r, status: ORG_MEMBER_STATUS.INVITED })));
    const e = await refusal(ctx.service.invite({ urlTipId: ORG, body: inviteBody(ctx, PEOPLE[2], next()) }));
    expect(e).toMatchObject({ code: "invite_limit_reached" });
    expect(e.error).toContain("limit 3000");
  });
});
