/**
 * @file tests/db/roster-index-and-email-pool.test.js
 * @description Roster reads by org, member and add tx return exactly what a
 * walk over every row returns, in the same order, through inserts, status
 * changes, deletes and clear. countEmailsByAuthors gives each author the
 * same month total as summarizeContent, on every store.
 */
"use strict";

const fs = require("fs");
const os = require("os");
const path = require("path");
const SRC = path.resolve(__dirname, "../../src");
const SHARED = path.resolve(__dirname, "../../../shared");

const { initDAG } = require(path.join(SRC, "dag"));
const { utcMonth } = require(path.join(SHARED, "time"));

let tmpDir;
let seq = 0;
const open = [];
beforeAll(() => { tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "tip-roster-index-")); });
afterAll(async () => {
  for (const dag of open) { try { await dag.flush(); dag.close(); } catch { /* closed */ } }
  fs.rmSync(tmpDir, { recursive: true, force: true });
});
const STORES = [
  ["memory", () => { const d = initDAG({ dbPath: ":memory:" }); open.push(d); return d; }],
  ["sqlite", () => { const d = initDAG({ dbPath: path.join(tmpDir, `s-${seq++}.db`) }); open.push(d); return d; }],
];

const ORGS = ["tip://id/GB-1000000000000001", "tip://id/GB-2000000000000002"];
const PEOPLE = Array.from({ length: 6 }, (_, i) => `tip://id/IN-${String(i).padStart(16, "3")}`);
const T = 1795000000000;

function row(n, org, member, status = "invited", extra = {}) {
  return {
    invite_tx_id: `inv_${n}`, org_tip_id: org, member_tip_id: member, role: "author", status,
    invited_at: T + n, invited_claim: T + n, accepted_at: status === "active" ? T + n + 1 : null,
    add_tx_id: status === "active" ? `add_${n}` : null, removed_at: null, remove_tx_id: null, removed_by: null,
    ...extra,
  };
}

// What every roster read must equal: a walk over all rows in insertion order.
function walk(dag, pick) {
  const all = [];
  for (const org of ORGS) for (const r of dag.getOrgMembersByOrg(org)) all.push(r);
  return all.filter(pick);
}

describe.each(STORES)("roster reads (%s)", (name, make) => {
  test("by org and by member match a filter over every row, in order, through changes", () => {
    const dag = make();
    let n = 0;
    for (const p of PEOPLE) dag.saveOrgMember(row(++n, ORGS[0], p));
    for (const p of PEOPLE.slice(0, 3)) dag.saveOrgMember(row(++n, ORGS[1], p));
    // The in-memory index keeps the map's insertion order. SQLite returns its
    // own row order, unchanged by this index, so it is compared as a set.
    const ids = (rows) => (name === "memory" ? rows.map(r => r.invite_tx_id) : rows.map(r => r.invite_tx_id).sort());
    expect(ids(dag.getOrgMembersByOrg(ORGS[0]))).toEqual(["inv_1", "inv_2", "inv_3", "inv_4", "inv_5", "inv_6"]);
    expect(ids(dag.getOrgMembersByOrg(ORGS[1]))).toEqual(["inv_7", "inv_8", "inv_9"]);
    expect(ids(dag.getOrgMembersByMember(PEOPLE[1]))).toEqual(["inv_2", "inv_8"]);

    // A status change keeps the row's place in every index.
    dag.saveOrgMember(row(3, ORGS[0], PEOPLE[2], "active"));
    expect(ids(dag.getOrgMembersByOrg(ORGS[0]))).toEqual(["inv_1", "inv_2", "inv_3", "inv_4", "inv_5", "inv_6"]);
    expect(dag.getOrgMembersByOrg(ORGS[0]).find(r => r.invite_tx_id === "inv_3").status).toBe("active");
    expect(dag.getOrgMemberByAddTxId("add_3").invite_tx_id).toBe("inv_3");
    expect(dag.getOrgMemberByAddTxId("add_missing")).toBeNull();

    // Removal leaves the add tx findable; the row stays in its place.
    dag.saveOrgMember({ ...row(3, ORGS[0], PEOPLE[2], "active"), status: "removed", removed_at: T + 99 });
    expect(dag.getOrgMemberByAddTxId("add_3").status).toBe("removed");
    expect(walk(dag, r => r.member_tip_id === PEOPLE[2]).map(r => r.invite_tx_id))
      .toEqual(ids(dag.getOrgMembersByMember(PEOPLE[2])));
    expect(dag.getOrgMembersByOrg("tip://id/GB-0000000000000000")).toEqual([]);
    expect(dag.getOrgMembersByMember("tip://id/IN-0000000000000000")).toEqual([]);
  });
});

describe("roster index survives delete and clear (memory store)", () => {
  test("deleted rows leave every index; clear empties them", () => {
    const dag = initDAG({ dbPath: ":memory:" });
    dag.saveOrgMember(row(1, ORGS[0], PEOPLE[0], "active"));
    dag.saveOrgMember(row(2, ORGS[0], PEOPLE[1], "active"));
    const map = dag._store._orgMembers;
    expect(map.constructor.name).toBe("OrgMemberMap");
    map.delete("inv_1");
    expect(dag.getOrgMembersByOrg(ORGS[0]).map(r => r.invite_tx_id)).toEqual(["inv_2"]);
    expect(dag.getOrgMembersByMember(PEOPLE[0])).toEqual([]);
    expect(dag.getOrgMemberByAddTxId("add_1")).toBeNull();
    map.clear();
    expect(dag.getOrgMembersByOrg(ORGS[0])).toEqual([]);
    expect(dag.getOrgMemberByAddTxId("add_2")).toBeNull();
  });
});

function content(ctid, author, at, email) {
  return {
    ctid, author_tip_id: author, signer_tip_id: author, content_hash: `h-${ctid}`, origin_code: "OH",
    cna_version: "2.2", status: "active", registered_at: at,
    extras: email ? { email: { subject_hash: "x" } } : { title: "post" },
  };
}

describe.each(STORES)("countEmailsByAuthors (%s)", (_name, make) => {
  test("each author's count equals the month in summarizeContent, across month edges", () => {
    const dag = make();
    const nov = utcMonth(Date.UTC(2026, 10, 15));
    const [a, b, c] = PEOPLE;
    let n = 0;
    const add = (author, at, email) => dag.saveContent(content(`tip://c/OH-${String(++n).padStart(14, "0")}-e2e2`, author, at, email));
    add(a, nov.startMs, true);            // first instant of the month counts
    add(a, nov.startMs + 5, true);
    add(a, nov.startMs + 6, false);       // a post is not an email
    add(a, nov.nextStartMs - 1, true);    // last instant counts
    add(a, nov.nextStartMs, true);        // next month does not
    add(b, nov.startMs - 1, true);        // last month does not
    add(b, nov.startMs + 100, true);
    add(c, nov.startMs + 100, false);
    const got = dag.countEmailsByAuthors([a, b, c, PEOPLE[5]], nov.startMs, nov.nextStartMs);
    for (const who of [a, b, c, PEOPLE[5]]) {
      const m = (dag.summarizeContent({ author: who, tz: "UTC" }).months || []).find(x => x.month === nov.key);
      expect(got.get(who) || 0).toBe(m ? (m.emails || 0) : 0);
    }
    expect(got.get(a)).toBe(3);
    expect(got.get(b)).toBe(1);
    expect(dag.countEmailsByAuthors([], nov.startMs, nov.nextStartMs).size).toBe(0);
  });

  test("a team larger than one SQLite parameter chunk is counted in full", () => {
    const dag = make();
    const nov = utcMonth(Date.UTC(2026, 10, 15));
    const team = Array.from({ length: 1201 }, (_, i) => `tip://id/US-${String(i).padStart(16, "0")}`);
    team.forEach((t, i) => dag.saveContent(content(`tip://c/OH-${String(i).padStart(14, "0")}-f1f1`, t, nov.startMs + i, true)));
    const got = dag.countEmailsByAuthors(team, nov.startMs, nov.nextStartMs);
    expect([...got.values()].reduce((s, v) => s + v, 0)).toBe(1201);
  });
});
