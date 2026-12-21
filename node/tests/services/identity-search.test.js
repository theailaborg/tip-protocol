"use strict";
// Search behaviour at scale, on a small stand-in for the dag: common names, snapshot resets,
// the background build, and that no request ever rebuilds or walks the whole table.
const { createIdentityService } = require("../../src/services/identity-service");

const id = (n) => "tip://id/US-" + n.toString(16).padStart(16, "0");
function fakeDag(names) {
  const rows = new Map(names.map((name, i) => [id(i + 1), { tip_id: id(i + 1), creator_name: name, status: "active", tip_id_type: "personal", region: "US" }]));
  const saved = [], resets = [];
  const dag = {
    calls: { all: 0 },
    getIdentity: (t) => rows.get(t) ?? null,
    getAllIdentities: () => { dag.calls.all++; return [...rows.values()]; },
    identityCount: () => rows.size,
    isRevoked: () => false,
    getOrgMembersByMember: () => [],
    onIdentitySaved: (f) => saved.push(f),
    onIdentitiesReset: (f) => resets.push(f),
    save(rec) { rows.set(rec.tip_id, rec); saved.forEach((f) => f(rec.tip_id)); },
    dropQuietly(t) { rows.delete(t); },
    reset() { resets.forEach((f) => f()); },
  };
  return dag;
}
const scoring = { getScore: () => ({ score: 500, tier: { name: "Verified" } }) };
const ids = (r) => r.results.map((x) => x.tip_id);
const settle = () => new Promise((r) => setImmediate(r));

describe("identity search at scale", () => {
  test("the exact person is found behind thousands of similar names", () => {
    const names = [];
    for (let i = 0; i < 5000; i++) names.push("Joanna Smith " + i);
    for (let i = 0; i < 3000; i++) names.push("Mark Smith " + i);
    names.push("John Smith");
    const dag = fakeDag(names), svc = createIdentityService({ dag, scoring, config: {} });
    const john = id(names.length);
    for (const q of ["john smith", "smith john", "John Sm", "smith jo"]) expect(ids(svc.search({ q }))[0]).toBe(john);
    expect(ids(svc.search({ q: "john" }))).toContain(john);
    expect(svc.search({ q: "jo" }).results).toHaveLength(10);
  });

  test("a snapshot that removes a person rebuilds once, in the background, never per search", async () => {
    const dag = fakeDag(["Ana Lopez", "Ana Ruiz", "Ben Ali"]);
    const svc = createIdentityService({ dag, scoring, config: {} });
    expect(dag.calls.all).toBe(1);
    dag.dropQuietly(id(2));
    for (let i = 0; i < 5; i++) svc.search({ q: "ana" });
    expect(dag.calls.all).toBe(1);                          // requests never rebuild
    expect(ids(svc.search({ q: "ana" }))).toEqual([id(1)]); // a dropped row is never returned
    dag.reset();                                             // the sync tells the index
    expect(dag.calls.all).toBe(2);
    dag.save({ tip_id: id(9), creator_name: "Ana Kim", status: "active", tip_id_type: "personal" });
    expect(ids(svc.search({ q: "ana k" }))).toEqual([id(9)]);
  });

  test("a big network indexes in slices and answers 503 until ready", async () => {
    const names = Array.from({ length: 60000 }, (_, i) => "Person " + i.toString(36));
    const dag = fakeDag(names), svc = createIdentityService({ dag, scoring, config: {} });
    expect(() => svc.search({ q: "person" })).toThrow(expect.objectContaining({ status: 503, code: "search_warming_up" }));
    dag.save({ tip_id: id(70000), creator_name: "Zara New", status: "active", tip_id_type: "personal" });
    for (let i = 0; i < 10 && !(() => { try { svc.search({ q: "zz" }); return true; } catch { return false; } })(); i++) await settle();
    expect(ids(svc.search({ q: "zara" }))).toEqual([id(70000)]); // saved during the build, still found
    expect(svc.search({ q: "person 1a" }).results.length).toBeGreaterThan(0);
  });
});
