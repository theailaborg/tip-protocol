/**
 * @file tests/shared/gov-id-encoding.test.js
 * @description The dedup hash stands for one person or organization for good.
 * encodeGovId packs the ID into one field element of the circuit. An ID that
 * does not fit there must be refused: shortened, two holders would share one
 * hash and the second one could never register.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const path = require("path");
const SHARED = path.resolve(__dirname, "../../../shared");
const { encodeGovId, generateDedupProof, verifyDedupProof } = require(path.join(SHARED, "zk"));
const { canonicalizeGovId, GOV_ID_MAX_CHARS } = require(path.join(SHARED, "gov-id"));

jest.setTimeout(120_000);

/** The code of a refusal, or the number the ID was given. */
function outcome(govId) {
  try { return encodeGovId(govId); } catch (e) { return e.code || `no code: ${e.message}`; }
}

describe("encodeGovId: an ID that fits keeps its hash", () => {
  // Values of node 2.10.0. Any of them may already be on the ledger.
  test.each([
    ["A", "65"],
    ["0", "48"],
    ["32-0727201", "944400398948779569201"],
    ["TEST 0000 1234", "26080550215963303854335996724"],
    ["U72900KA2019PTC104729", "124542753684580031163237228809417434262687685489209"],
    ["1".repeat(30), "339511788918199341763065009946678459904104748811393446854740015150346545"],
  ])("%s", (govId, number) => {
    expect(encodeGovId(govId)).toBe(number);
  });

  test("the whole dedup hash is the one of node 2.10.0, and its proof verifies", async () => {
    const { dedup_hash, proof } = await generateDedupProof("TEST 0000 1234", "1990-05-15", "IN");
    expect(dedup_hash).toBe("10905486288048992411247655973059357878087766750504977502568228836561382992010");
    await expect(verifyDedupProof(dedup_hash, proof)).resolves.toBe(true);
  });

  test("separators do not count toward the bound", () => {
    const bare = "1".repeat(GOV_ID_MAX_CHARS);
    expect(encodeGovId(bare.split("").join(" - "))).toBe(encodeGovId(bare));
  });
});

describe("encodeGovId: an ID longer than the bound", () => {
  const a = "US-CA-" + "1".repeat(26) + "-AAAA";
  const b = "US-CA-" + "1".repeat(26) + "-BBBB";

  test("two IDs that agree on their first 30 characters are both refused", () => {
    expect(canonicalizeGovId(a).slice(0, GOV_ID_MAX_CHARS)).toBe(canonicalizeGovId(b).slice(0, GOV_ID_MAX_CHARS));
    expect([outcome(a), outcome(b)]).toEqual(["GOV_ID_TOO_LONG", "GOV_ID_TOO_LONG"]);
  });

  test("the bound itself is accepted, one character more is not", () => {
    expect(outcome("1".repeat(GOV_ID_MAX_CHARS))).toMatch(/^\d+$/);
    expect(outcome("1".repeat(GOV_ID_MAX_CHARS + 1))).toBe("GOV_ID_TOO_LONG");
  });

  test("no proof is made for it", async () => {
    await expect(generateDedupProof(a, "1990-05-15", "US")).rejects.toMatchObject({ code: "GOV_ID_TOO_LONG" });
  });

  test("the refusal gives the reason and never the ID", () => {
    let message = "";
    try { encodeGovId("1".repeat(20) + "SECRET" + "2".repeat(20)); } catch (e) { message = e.message; }
    expect(message).toMatch(/46 letters and digits, the maximum is 30/);
    expect(message).not.toMatch(/SECRET|1111|2222/);
  });
});

describe("encodeGovId: holders registered before the refusal", () => {
  // Node 2.10.0 gave these numbers for the whole ID.
  test("the first 30 characters of a longer ID still give the old number", () => {
    const old = "588893197792611023177919630645985079932432094762554414723270440947626289";
    expect(encodeGovId(canonicalizeGovId("US-CA-" + "1".repeat(26) + "-AAAA").slice(0, GOV_ID_MAX_CHARS))).toBe(old);
  });

  test("a seeded juror keeps the number, with 22 characters of the key", () => {
    const key = "0123456789abcdef01234567";
    const old = "492162913844859136862764176186928549052126165554443590275945093454312501";
    expect(outcome(`GOV-JUROR-${key}`)).toBe("GOV_ID_TOO_LONG");
    expect(encodeGovId(`GOV-JUROR-${key.slice(0, 22)}`)).toBe(old);
  });
});
