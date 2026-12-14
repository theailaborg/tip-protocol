/**
 * @file tests/scripts/org-key-file.test.js
 * @description The organization key file register-org.js writes is locked with
 * 12 recovery words and never carries the date of incorporation or founding.
 * Older files carried `incorporated` in the clear, next to a lock made from
 * that same date. Files locked with the date (v2) must still open.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const path = require("path");
const fs = require("fs");
const os = require("os");
const SCRIPTS = path.resolve(__dirname, "../../../scripts");
const SHARED = path.resolve(__dirname, "../../../shared");
const { buildOrgKeyFile, assertNoUnlockDate, dateForms } = require(path.join(SCRIPTS, "org-key-file"));
const { readKeyFile, datePassword, encryptPrivateKey, generatePhrase } = require(path.join(SHARED, "key-file"));
const { KEY_FILE_EXPORT } = require(path.join(SHARED, "constants"));
const { parseLabOrgId, generateLabOrgId } = require(path.join(SHARED, "org-id-schemes"));

const DATE = "2021-06-28";
const TIP_ID = "tip://id/IN-0123456789abcdef";
const KEYPAIR = { publicKey: "cd".repeat(1952), privateKey: "ab".repeat(4032) };

function build(overrides = {}) {
  return buildOrgKeyFile({
    tipId: TIP_ID,
    keypair: KEYPAIR,
    phrase: overrides.phrase || generatePhrase(),
    incorporated: DATE,
    vpId: "tip://vp/US-fedcba9876543210",
    orgName: "Example Media Private Limited",
    region: "IN",
    scheme: { normalized: "U74999MH2021PTC123456", name: "IN-CIN" },
    regNumber: "u74999mh2021ptc123456",
    dedupHash: "e".repeat(64),
    registeredAt: 1759633200000,
    registeredOn: "https://node.theailab.org",
    exportedAt: "2026-10-05T03:00:00.000Z",
    ...overrides,
  });
}

function withFile(text, fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tip-org-key-"));
  const file = path.join(dir, "id-IN-0123456789abcdef.tip.json");
  try {
    fs.writeFileSync(file, text, { mode: 0o600 });
    return fn(file);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

describe("organization key file", () => {
  test("the written JSON has no incorporated key and no date in any spelling", () => {
    const { keyFile, keyFileText } = build();
    const doc = JSON.parse(keyFileText);
    expect(doc).not.toHaveProperty("incorporated");
    expect(keyFile).not.toHaveProperty("incorporated");
    for (const k of Object.keys(doc)) expect(k).not.toMatch(/incorporat|found|dob/i);
    for (const form of [...dateForms(DATE), "28.06.2021", "2021/06/28"]) {
      expect(keyFileText).not.toContain(form);
    }
    expect(doc.warning).not.toMatch(/date|incorporat|found/i);
    expect(doc.warning).toMatch(/12-word recovery phrase/);
  });

  test("a Lab-issued file keeps its ledger fields and still has no founding date", () => {
    const labId = generateLabOrgId("US");
    const { keyFileText } = build({
      region: "US", scheme: parseLabOrgId(labId, "US"), regNumber: null, labIssued: true, vpUrl: "https://vp.theailab.org",
    });
    const doc = JSON.parse(keyFileText);
    expect(doc.lab_org_id).toBe(labId);
    expect(doc.org_id_basis).toBe("lab_issued");
    expect(doc.vp_ledger).toBe("https://vp.theailab.org");
    expect(doc).not.toHaveProperty("incorporated");
    for (const form of dateForms(DATE)) expect(keyFileText).not.toContain(form);
  });

  test("it is a v3 file that opens with the 12 words and not with the date", () => {
    const phrase = generatePhrase();
    const { keyFileText } = build({ phrase });
    const doc = JSON.parse(keyFileText);
    expect(doc.version).toBe(KEY_FILE_EXPORT.PHRASE_VERSION);
    expect(doc.lock).toBe(KEY_FILE_EXPORT.PHRASE_LOCK);
    expect(doc.tip_id_type).toBe("organization");
    withFile(keyFileText, (file) => {
      const read = readKeyFile(file, phrase);
      expect(read.private_key).toBe(KEYPAIR.privateKey);
      expect(read.public_key).toBe(KEYPAIR.publicKey);
      expect(read.tip_id).toBe(TIP_ID);
      expect(() => readKeyFile(file, datePassword(DATE))).toThrow();
    });
  });

  test("refuses to build without a canonical 12-word phrase", () => {
    expect(() => build({ phrase: "abandon abandon" })).toThrow(/recovery phrase/);
    expect(() => build({ phrase: generatePhrase().toUpperCase() })).toThrow(/recovery phrase/);
  });

  test("an older v2 file locked with the date still opens with the date", () => {
    const v2 = JSON.stringify({
      version: KEY_FILE_EXPORT.VERSION,
      tipId: TIP_ID,
      publicKey: KEYPAIR.publicKey,
      encrypted: encryptPrivateKey(KEYPAIR.privateKey, datePassword(DATE)),
      algorithm: KEY_FILE_EXPORT.ALGORITHM,
      sigAlgorithm: KEY_FILE_EXPORT.SIG_ALGORITHM,
      tip_id_type: "organization",
      incorporated: DATE,
    }, null, 2);
    withFile(v2, (file) => {
      const read = readKeyFile(file, datePassword(DATE));
      expect(read.private_key).toBe(KEYPAIR.privateKey);
      expect(read.tip_id).toBe(TIP_ID);
      expect(() => readKeyFile(file, null)).toThrow(/date is required/);
    });
  });
});

describe("the date guard", () => {
  test("rejects a date field, a value equal to the date, or a warning that names it", () => {
    expect(() => assertNoUnlockDate({ incorporated: DATE }, DATE)).toThrow(/incorporated/);
    expect(() => assertNoUnlockDate({ founded_on: "x" }, DATE)).toThrow(/founded_on/);
    expect(() => assertNoUnlockDate({ note: "06/28/2021" }, DATE)).toThrow(/note/);
    expect(() => assertNoUnlockDate({ note: "06282021" }, DATE)).toThrow(/note/);
    expect(() => assertNoUnlockDate({ warning: `Locked with ${DATE}.` }, DATE)).toThrow(/warning/);
    expect(() => assertNoUnlockDate({ warning: "Locked with the date of incorporation (MM/DD/YYYY)." }, DATE)).toThrow(/warning/);
  });

  test("does not raise a false alarm on look-alike digits", () => {
    expect(() => assertNoUnlockDate({
      exportedAt: `${DATE}T09:00:00.000Z`,
      publicKey: `00${datePassword(DATE)}00`,
      encrypted: `A${datePassword(DATE)}B`,
    }, DATE)).not.toThrow();
  });
});

describe("register-org.js", () => {
  const src = fs.readFileSync(path.join(SCRIPTS, "register-org.js"), "utf8");

  test("builds its key file through the guarded builder, never inline", () => {
    expect(src).toMatch(/require\("\.\/org-key-file"\)/);
    expect(src).not.toMatch(/encryptPrivateKey\(/);
    expect(src).not.toMatch(/KEY_FILE_EXPORT\.(VERSION|PHRASE_VERSION)/);
  });

  test("hands over by default, deletes the local file after, and keeps --no-handover", () => {
    expect(src).toMatch(/require\("\.\/vp-recovery-handover"\)/);
    expect(src).toMatch(/--no-handover/);
    expect(src).toMatch(/fs\.unlinkSync\(credPath\)/);
  });

  test("has no em or en dashes", () => {
    for (const f of ["register-org.js", "org-key-file.js", "vp-recovery-handover.js"]) {
      expect(fs.readFileSync(path.join(SCRIPTS, f), "utf8")).not.toMatch(/[\u2013\u2014]/);
    }
  });
});
