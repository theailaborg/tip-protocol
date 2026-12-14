/**
 * @file tests/org-id-schemes.test.js
 * @description Company registration identifiers are canonicalised one way only.
 *
 * The validator and the ZK encoder used to keep separate normalisers that
 * disagreed on hyphens, so a US EIN written the way the IRS prints it was
 * refused while hashing identically to its bare form. These tests pin the
 * shared rule and the length bound that stops two companies truncating into
 * one identity.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const path = require("path");
const SHARED = path.resolve(__dirname, "../../shared");
const { resolveIdScheme } = require(path.join(SHARED, "org-id-schemes"));
const { canonicalizeGovId, GOV_ID_MAX_CHARS } = require(path.join(SHARED, "gov-id"));

// ═══════════════════════════════════════════════════════════════════════════
describe("resolveIdScheme , punctuation is presentation, not identity", () => {
  // The IRS prints an EIN as XX-XXXXXXX. Partners paste it that way.
  test.each([
    ["32-0727201", "IRS printed form"],
    ["320727201", "bare digits"],
    ["32 0727201", "space separated"],
    ["32.0727201", "dot separated"],
    ["  32-0727201  ", "surrounding whitespace"],
  ])("US EIN accepted as %s (%s)", (input) => {
    const r = resolveIdScheme("US", input);
    expect(r.name).toBe("EIN (federal)");
    expect(r.normalized).toBe("320727201");
  });

  test("every printed EIN form collapses to one canonical value", () => {
    const forms = ["32-0727201", "320727201", "32 0727201", "32.0727201"];
    const canon = new Set(forms.map(f => resolveIdScheme("US", f).normalized));
    expect(canon.size).toBe(1);
  });

  // These two schemes use hyphens structurally, so they must survive the strip.
  test("US state fallback accepted with and without its hyphens", () => {
    for (const v of ["US-VA-1234567", "USVA1234567"]) {
      const r = resolveIdScheme("US", v);
      expect(r.name).toBe("namespaced state number");
      expect(r.normalized).toBe("USVA1234567");
    }
  });

  test("German court-qualified number accepted with and without its hyphens", () => {
    for (const v of ["DE-HRB-12345-MUC", "DEHRB12345MUC"]) {
      const r = resolveIdScheme("DE", v);
      expect(r.name).toBe("court-qualified HRB/HRA");
      expect(r.normalized).toBe("DEHRB12345MUC");
    }
  });

  test("a state number never matches the EIN rule, and vice versa", () => {
    expect(resolveIdScheme("US", "US-VA-1234567").key).toBe("state");
    expect(resolveIdScheme("US", "320727201").key).toBe("company");
  });

  test("Indian CIN accepted, spacing ignored", () => {
    const spaced = resolveIdScheme("IN", "U72900 MH2021 PTC362851");
    const bare = resolveIdScheme("IN", "U72900MH2021PTC362851");
    expect(spaced.name).toBe("CIN");
    expect(spaced.normalized).toBe(bare.normalized);
  });

  test("LLPIN resolves to its own scheme, not CIN", () => {
    expect(resolveIdScheme("IN", "AAB-1234").name).toBe("LLPIN");
  });

  // A dropped leading zero is a different company, so the strip must not touch
  // digits , only separators.
  test("UK leading zeros survive canonicalisation", () => {
    expect(resolveIdScheme("GB", "01234567").normalized).toBe("01234567");
  });
});

// ═══════════════════════════════════════════════════════════════════════════
describe("resolveIdScheme , refusals", () => {
  test("a country with no scheme stops the run", () => {
    expect(() => resolveIdScheme("BR", "123456789")).toThrow(/no registration-number scheme/);
  });

  test("a wrong shape is refused with what the jurisdiction expects", () => {
    expect(() => resolveIdScheme("GB", "123")).toThrow(/not a valid registration number for GB/);
  });

  test("an EIN of the wrong length is refused, not silently padded", () => {
    expect(() => resolveIdScheme("US", "3207272")).toThrow(/not a valid registration number/);
  });
});

// ═══════════════════════════════════════════════════════════════════════════
// encodeGovId truncates at GOV_ID_MAX_CHARS. Left unguarded, two companies
// agreeing on that many characters mint ONE permanent identity between them.
describe("resolveIdScheme , truncation guard", () => {
  const overLong = "US-CA-" + "1".repeat(26) + "-AAAA";   // 34 chars canonical

  test("an over-length identifier is refused rather than truncated", () => {
    expect(canonicalizeGovId(overLong).length).toBeGreaterThan(GOV_ID_MAX_CHARS);
    expect(() => resolveIdScheme("US", overLong)).toThrow(/maximum 30/);
  });

  test("the refusal names the collision, so the operator knows why", () => {
    expect(() => resolveIdScheme("US", overLong)).toThrow(/single permanent identity/);
  });

  test("two identifiers that would have collided are both refused", () => {
    const a = "US-CA-" + "1".repeat(26) + "-AAAA";
    const b = "US-CA-" + "1".repeat(26) + "-BBBB";
    // Same first 30 characters: this is the collision the guard exists to stop.
    expect(canonicalizeGovId(a).slice(0, GOV_ID_MAX_CHARS))
      .toBe(canonicalizeGovId(b).slice(0, GOV_ID_MAX_CHARS));
    expect(() => resolveIdScheme("US", a)).toThrow();
    expect(() => resolveIdScheme("US", b)).toThrow();
  });

  test("a value exactly at the bound is still accepted", () => {
    const atBound = "US" + "CA" + "1".repeat(GOV_ID_MAX_CHARS - 4);
    expect(canonicalizeGovId(atBound).length).toBe(GOV_ID_MAX_CHARS);
    expect(resolveIdScheme("US", atBound).key).toBe("state");
  });
});

// ═══════════════════════════════════════════════════════════════════════════
// The original defect was two normalisers drifting apart. This is the test
// that fails if anyone reintroduces a second one.
describe("the validator and the ZK encoder agree", () => {
  const { encodeGovId } = require(path.join(SHARED, "zk"));

  test.each([
    ["US", "32-0727201"],
    ["US", "320727201"],
    ["US", "US-VA-1234567"],
    ["DE", "DE-HRB-12345-MUC"],
    ["IN", "U72900MH2021PTC362851"],
    ["GB", "01234567"],
  ])("%s %s hashes the canonical value the validator returned", (country, input) => {
    const { normalized } = resolveIdScheme(country, input);
    expect(encodeGovId(input)).toBe(encodeGovId(normalized));
  });

  test("hyphenated and bare EIN encode identically", () => {
    expect(encodeGovId("32-0727201")).toBe(encodeGovId("320727201"));
  });

  test("resolveIdScheme returns exactly canonicalizeGovId's output", () => {
    for (const [c, v] of [["US", "32-0727201"], ["IN", "U72900MH2021PTC362851"]]) {
      expect(resolveIdScheme(c, v).normalized).toBe(canonicalizeGovId(v));
    }
  });
});

// ═══════════════════════════════════════════════════════════════════════════
// "US" plus any two letters used to pass, so US-AI-123 posed as a state number.
describe("resolveIdScheme , US state numbers need a real state code", () => {
  test.each(["US-AI-1234567", "US-XX-1234567", "USZZ1234567"])("%s is refused", (v) => {
    expect(() => resolveIdScheme("US", v)).toThrow(/not a valid registration number for US/);
  });

  test.each(["US-MI-800123456", "US-DC-1234", "US-PR-5678"])("%s is accepted", (v) => {
    expect(resolveIdScheme("US", v).key).toBe("state");
  });

  test("the returned scheme carries no internal predicate", () => {
    expect(resolveIdScheme("US", "US-MI-800123456").check).toBeUndefined();
  });
});

// ═══════════════════════════════════════════════════════════════════════════
// Lab-issued IDs stand in for a registry number the organization does not have
// yet. Only their dedup hash reaches the chain, so a mistyped ID would mint a
// different, permanent identity: the check digits must refuse every typo.
describe("Lab-issued org IDs", () => {
  const { generateLabOrgId, parseLabOrgId, ORG_ID_SCHEMES } = require(path.join(SHARED, "org-id-schemes"));
  const { LAB_ORG_ID } = require(path.join(SHARED, "constants"));
  const { encodeGovId } = require(path.join(SHARED, "zk"));
  const LETTERS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";

  test("generated IDs have the display shape and parse back", () => {
    const id = generateLabOrgId("US");
    expect(id).toMatch(/^TIPORG-US-[0-9A-HJKMNP-TV-Z]{12}-\d{2}$/);
    const parsed = parseLabOrgId(id, "US");
    expect(parsed.key).toBe("lab");
    expect(parsed.display).toBe(id);
    expect(parsed.normalized).toBe(id.replace(/-/g, ""));
  });

  // The VP issues these IDs from its own (Python) code; both sides must agree on these.
  test.each([
    ["TIPORG-US-3MKXNR63CBQX-64", "US"],
    ["TIPORG-GB-0000000000Z0-27", "GB"],
    ["TIPORG-IN-ZZZZZZZZZZZZ-90", "IN"],
  ])("golden vector %s validates", (id, cc) => {
    expect(parseLabOrgId(id, cc).display).toBe(id);
  });

  test("the canonical form fits the hash input and hashes like its display form", () => {
    const id = generateLabOrgId("GB");
    const { normalized } = parseLabOrgId(id, "GB");
    expect(normalized.length).toBeLessThanOrEqual(GOV_ID_MAX_CHARS);
    expect(encodeGovId(id)).toBe(encodeGovId(normalized));
  });

  test("IDs do not repeat", () => {
    const ids = new Set(Array.from({ length: 2000 }, () => generateLabOrgId("US")));
    expect(ids.size).toBe(2000);
  });

  test("lowercase and spaced input is accepted as the same ID", () => {
    const id = generateLabOrgId("IN");
    const messy = ` ${id.toLowerCase().replace(/-/g, " ")} `;
    expect(parseLabOrgId(messy, "in").normalized).toBe(parseLabOrgId(id, "IN").normalized);
  });

  test("every single-character substitution is refused", () => {
    for (let k = 0; k < 25; k++) {
      const n = generateLabOrgId("US").replace(/-/g, "");
      for (let i = 6; i < n.length; i++) {
        const pool = i < 8 ? LETTERS : i < 20 ? LAB_ORG_ID.ALPHABET : "0123456789";
        for (const c of pool) {
          if (c === n[i]) continue;
          expect(() => parseLabOrgId(n.slice(0, i) + c + n.slice(i + 1), "US")).toThrow();
        }
      }
    }
  });

  test("every adjacent transposition is refused", () => {
    for (let k = 0; k < 100; k++) {
      const n = generateLabOrgId("US").replace(/-/g, "");
      for (let i = 8; i < n.length - 1; i++) {
        if (n[i] === n[i + 1]) continue;
        expect(() => parseLabOrgId(n.slice(0, i) + n[i + 1] + n[i] + n.slice(i + 2), "US")).toThrow();
      }
    }
  });

  test.each(["I", "L", "O", "U"])("look-alike letter %s is refused, not folded to a digit", (c) => {
    const [prefix, cc, random, check] = generateLabOrgId("US").split("-");
    const typo = `${prefix}-${cc}-${c}${random.slice(1)}-${check}`;
    expect(() => parseLabOrgId(typo, "US")).toThrow(/not a Lab-issued org ID/);
  });

  test("an ID issued for one country is refused for another", () => {
    expect(() => parseLabOrgId(generateLabOrgId("US"), "GB")).toThrow(/issued for US, not GB/);
  });

  test("a country outside ISO 3166 is refused", () => {
    expect(() => generateLabOrgId("ZZ")).toThrow(/ISO 3166/);
    expect(() => parseLabOrgId(generateLabOrgId("US"), "ZZ")).toThrow(/ISO 3166/);
  });

  test("a Lab-issued ID is never accepted as a registry number", () => {
    for (const country of Object.keys(ORG_ID_SCHEMES)) {
      expect(() => resolveIdScheme(country, generateLabOrgId(country))).toThrow(/Lab-issued org ID/);
    }
  });

  test("no registry scheme shape can be mistaken for a Lab-issued ID", () => {
    for (const v of ["320727201", "US-MI-800123456", "U72900MH2021PTC362851", "01234567"]) {
      expect(() => parseLabOrgId(v, "US")).toThrow(/not a Lab-issued org ID/);
    }
  });
});
