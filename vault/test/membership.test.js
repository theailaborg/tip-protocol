// Organization rosters as the TIP node sends them: times are ISO text, not numbers. A place
// approved for an organization must keep files for its active members (found live 2026-12-15:
// every member was refused because "2026-10-09T15:43:28.952Z" read as NaN).
import test from "node:test";
import assert from "node:assert/strict";
import { createMembershipResolver, rowActiveAt, timeOf } from "../server/membership.js";

const ORG = "tip://id/US-a21dde7b7e7e1fae", A = "tip://id/US-ed1c6dbddac62443", B = "tip://id/IN-5f3727d5ba988ff7", C = "tip://id/US-cfe1edb67ee2b75f";
const nodeAnswer = { ok: true, status: 200, data: { org_tip_id: ORG, members: [
  { member_tip_id: A, role: "author", roles: ["author"], status: "active", accepted_at: "2026-10-09T15:43:28.952Z", removed_at: null },
  { member_tip_id: B, role: "reviewer", roles: ["reviewer", "editor"], status: "active", accepted_at: "2026-11-01T10:00:00.000Z", removed_at: null },
], removed: [
  { member_tip_id: C, role: "author", roles: ["author"], accepted_at: "2026-10-01T00:00:00.000Z", removed_at: "2026-11-15T00:00:00.000Z" },
] } };
const fetchImpl = async (url) => ({ ok: true, status: 200, json: async () => { assert.ok(url.includes(encodeURIComponent(ORG))); return nodeAnswer; } });

test("timeOf reads ISO text, epoch numbers and digit strings; anything else is no time", () => {
  assert.equal(timeOf("2026-10-09T15:43:28.952Z"), Date.UTC(2026, 9, 9, 15, 43, 28, 952));
  assert.equal(timeOf(1797346903553), 1797346903553);
  assert.equal(timeOf("1797346903553"), 1797346903553);
  for (const bad of [null, undefined, "", "  ", "soon", NaN, Infinity, {}, []]) assert.ok(Number.isNaN(timeOf(bad)), String(bad));
});

test("rowActiveAt with node rows: active, before joining, after removal, unreadable times", () => {
  const now = Date.UTC(2026, 11, 15);
  assert.equal(rowActiveAt(nodeAnswer.data.members[0], now), true);
  assert.equal(rowActiveAt(nodeAnswer.data.members[0], Date.UTC(2026, 9, 1)), false, "before accepting");
  assert.equal(rowActiveAt(nodeAnswer.data.removed[0], Date.UTC(2026, 10, 1)), true, "while a member");
  assert.equal(rowActiveAt(nodeAnswer.data.removed[0], now), false, "after removal");
  assert.equal(rowActiveAt({ accepted_at: "garbage", removed_at: null }, now), false);
  assert.equal(rowActiveAt({ accepted_at: "2026-10-09T15:43:28.952Z", removed_at: "garbage" }, now), false, "an unreadable removal never counts as still active");
});

test("an approved organization's active members pass, removed and unknown people do not", async () => {
  const m = createMembershipResolver({ baseUrl: "https://node2.example", fetchImpl });
  const now = Date.UTC(2026, 11, 15);
  assert.equal(await m.isMember(ORG, A, now), true);
  assert.equal(await m.isMember(ORG, B, now), true);
  assert.equal(await m.isMember(ORG, C, now), false, "removed member");
  assert.equal(await m.isMember(ORG, "tip://id/US-0000000000000099", now), false, "never a member");
  assert.equal(await m.isEditor(ORG, B, now), true);
  assert.equal(await m.isEditor(ORG, A, now), false);
  assert.deepEqual(await m.editors(ORG, now), [B]);
});
