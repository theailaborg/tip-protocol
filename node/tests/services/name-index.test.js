"use strict";
const { PrefixIndex, normalizeName, nameTokens, mergeSorted } = require("../../src/services/name-index");

describe("name normalization", () => {
  test("accents, case and punctuation do not matter", () => {
    expect(normalizeName("  José  O'Brien-Núñez ")).toBe("jose o brien nunez");
    expect(nameTokens("Zoë ZOË zoe")).toEqual(["zoe"]);
  });
  test("names in any script are kept as words", () => {
    expect(nameTokens("王小明")).toEqual(["王小明"]);
    expect(nameTokens("محمد علي")).toEqual(["محمد", "علي"]);
    expect(nameTokens("Анна Петрова")).toEqual(["анна", "петрова"]);
  });
  test("at most eight words, nothing for an empty name", () => {
    expect(nameTokens("a b c d e f g h i j")).toHaveLength(8);
    expect(nameTokens(null)).toEqual([]);
    expect(nameTokens("  --  ")).toEqual([]);
  });
});

describe("PrefixIndex", () => {
  test("finds by any word prefix, keeps one copy per id, forgets on delete", () => {
    const ix = new PrefixIndex();
    ix.set("id1", ["john", "smith"]);
    ix.set("id2", ["johanna", "smith"]);
    ix.set("id3", ["jo"]);
    expect([...ix.prefix("jo")].map((h) => h.id)).toEqual(["id3", "id2", "id1"]);
    expect([...ix.prefix("smi")].map((h) => h.id).sort()).toEqual(["id1", "id2"]);
    ix.set("id1", ["jon", "smyth"]); // a changed name replaces the old keys
    expect([...ix.prefix("john")]).toEqual([]);
    expect([...ix.prefix("smy")].map((h) => h.id)).toEqual(["id1"]);
    ix.delete("id2");
    expect([...ix.prefix("smi")]).toEqual([]);
    ix.set("id2", ["johanna"]); ix.delete("id2"); ix.set("id2", ["johanna"]);
    expect([...ix.prefix("joh")].map((h) => h.id)).toEqual(["id2"]);
    expect(ix.size).toBe(3);
  });
  test("a one-character prefix reads nothing, and a scan stops at its cap", () => {
    const ix = new PrefixIndex();
    for (let i = 0; i < 50; i++) ix.set("id" + i, ["maria"]);
    expect([...ix.prefix("m")]).toEqual([]);
    expect([...ix.prefix("ma", 10)]).toHaveLength(10);
  });
  test("a busy bucket takes steady additions and deletions without a rewrite each time", () => {
    const ix = new PrefixIndex();
    for (let i = 0; i < 20000; i++) ix.set("a" + i, ["john", "x" + i]);
    const big = ix.buckets.get("jo").big.length;
    ix.set("new1", ["johnny"]); ix.set("new2", ["joan"]);
    expect(ix.buckets.get("jo").big.length).toBe(big);        // went to the small run
    expect([...ix.prefix("johnn")].map((h) => h.id)).toEqual(["new1"]);
    ix.delete("a5"); ix.delete("new2");
    expect([...ix.prefix("joa")]).toEqual([]);
    const all = [...ix.prefix("john", 100000)].map((h) => h.id);
    expect(all).toHaveLength(20000); expect(all).not.toContain("a5"); expect(all).toContain("new1");
    expect(ix.count("john")).toBeGreaterThanOrEqual(20000);
  });
  test("whole-name keys: as written, first and last, last first", () => {
    const { nameKeys } = require("../../src/services/name-index");
    expect(nameKeys("Maria Grace Okafor")).toEqual(["maria grace okafor", "maria okafor", "okafor maria"]);
    expect(nameKeys("Cher")).toEqual(["cher"]);
  });
  test("mergeSorted keeps order and drops duplicates", () => {
    expect(mergeSorted(["a", "c", "e"], ["b", "c", "f"])).toEqual(["a", "b", "c", "e", "f"]);
  });
  test("one lookup stays fast with 500,000 people", () => {
    const first = ["john", "maria", "wei", "fatima", "jose", "anna", "mohammed", "li", "sara", "david"];
    const last = ["smith", "garcia", "wang", "khan", "silva", "ivanova", "ali", "chen", "kim", "patel"];
    const ix = new PrefixIndex();
    for (let i = 0; i < 500000; i++) ix.set("tip://id/US-" + i.toString(16).padStart(16, "0"), [first[i % 10], last[(i * 7) % 10], "x" + i.toString(36)]);
    [...ix.prefix("jo", 1)]; // first read of a bucket merges its pending entries once
    const t0 = process.hrtime.bigint();
    let hits = 0;
    for (let i = 0; i < 1000; i++) for (const h of ix.prefix(i % 2 ? "garc" : "x" + i.toString(36), 10)) hits += h.id ? 1 : 0;
    const perQueryMs = Number(process.hrtime.bigint() - t0) / 1e6 / 1000;
    expect(hits).toBeGreaterThan(1000);
    expect(perQueryMs).toBeLessThan(1);
  });
});
