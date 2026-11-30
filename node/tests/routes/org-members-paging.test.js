/**
 * @file tests/routes/org-members-paging.test.js
 * @description GET /identity/:org/members pages with ?limit and ?offset. Each
 * list is the same window of the full list, totals come in `page`, and a
 * request without limit or offset gets the whole roster exactly as before.
 */
"use strict";

const path = require("path");
const SRC = path.resolve(__dirname, "../../src");
const SHARED = path.resolve(__dirname, "../../../shared");

const { nowMs } = require(path.join(SHARED, "time"));
const { ORG_MEMBER_STATUS } = require(path.join(SHARED, "constants"));
const { initDAG } = require(path.join(SRC, "dag"));
const { createOrgMemberService } = require(path.join(SRC, "services", "org-member-service"));

const ORG = "tip://id/GB-600d3636845c06f2";
const person = (i) => `tip://id/IN-${String(i).padStart(16, "0")}`;

function setup() {
  const dag = initDAG({ dbPath: ":memory:" });
  dag.saveIdentity({
    tip_id: ORG, region: "GB", public_key: "00", root_public_key: "00", vp_id: "tip://vp/v1",
    verification_tier: "T1", founding: false, status: "active", tip_id_type: "organization", registered_at: 1,
  });
  const now = nowMs();
  let n = 0;
  const add = (status) => {
    n += 1;
    dag.saveOrgMember({
      invite_tx_id: `inv_${n}`, org_tip_id: ORG, member_tip_id: person(n), role: "author", status,
      invited_at: now - 1000, invited_claim: now - 1000,
      accepted_at: status === ORG_MEMBER_STATUS.INVITED || status === ORG_MEMBER_STATUS.CANCELLED ? null : now - 500,
      add_tx_id: status === ORG_MEMBER_STATUS.ACTIVE || status === ORG_MEMBER_STATUS.REMOVED ? `add_${n}` : null,
      removed_at: status === ORG_MEMBER_STATUS.REMOVED ? now - 100 : null, remove_tx_id: null, removed_by: null,
    });
  };
  for (let i = 0; i < 7; i++) add(ORG_MEMBER_STATUS.ACTIVE);
  for (let i = 0; i < 3; i++) add(ORG_MEMBER_STATUS.INVITED);
  add(ORG_MEMBER_STATUS.REMOVED);
  const service = createOrgMemberService({ dag, config: {}, submitTx: () => {} });
  return { service };
}
const ids = (list) => list.map((m) => m.invite_tx_id);

describe("members list paging", () => {
  test("without limit or offset the whole roster comes back, with no page object", async () => {
    const { service } = setup();
    const r = await service.listMembers(ORG, {});
    expect(r.members).toHaveLength(7);
    expect(r.pending_invites).toHaveLength(3);
    expect(r.page).toBeUndefined();
    expect(r.removed).toBeUndefined();
  });

  test("limit and offset give the same window of each list, with totals", async () => {
    const { service } = setup();
    const full = await service.listMembers(ORG, { include: "removed" });
    const p1 = await service.listMembers(ORG, { include: "removed", limit: "3" });
    const p3 = await service.listMembers(ORG, { include: "removed", limit: "3", offset: "6" });
    expect(ids(p1.members)).toEqual(ids(full.members).slice(0, 3));
    expect(ids(p3.members)).toEqual(ids(full.members).slice(6, 9));
    expect(ids(p1.pending_invites)).toEqual(ids(full.pending_invites).slice(0, 3));
    expect(p3.pending_invites).toEqual([]);
    expect(p1.page).toEqual({ limit: 3, offset: 0, members_total: 7, pending_invites_total: 3, removed_total: 1, cancelled_total: 0 });
    expect(p3.page).toMatchObject({ limit: 3, offset: 6, members_total: 7 });
    expect(p1.limit).toBe(full.limit);
  });

  test("walking the pages returns every member once, in order", async () => {
    const { service } = setup();
    const full = await service.listMembers(ORG, {});
    const seen = [];
    for (let offset = 0; offset < full.members.length; offset += 2) {
      seen.push(...ids((await service.listMembers(ORG, { limit: "2", offset: String(offset) })).members));
    }
    expect(seen).toEqual(ids(full.members));
  });

  test.each([
    [{ limit: "0" }], [{ limit: "501" }], [{ limit: "2.5" }], [{ limit: "abc" }],
    [{ limit: "5", offset: "-1" }], [{ offset: "3" }],
  ])("a bad page %j is refused with 400 invalid_page", async (q) => {
    const { service } = setup();
    await expect(service.listMembers(ORG, q)).rejects.toMatchObject({ status: 400, code: "invalid_page" });
  });

  test("the largest page, 500, is allowed", async () => {
    const { service } = setup();
    const r = await service.listMembers(ORG, { limit: "500" });
    expect(r.members).toHaveLength(7);
    expect(r.page).toMatchObject({ limit: 500, offset: 0 });
  });
});
