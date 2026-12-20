/**
 * @file tests/scripts/partner-readme.test.js
 * @description The partner bundle README must render and be written. It is a
 * template literal holding prose with backtick-quoted file names; an unescaped
 * backtick once ended the literal and crashed register-node.js after the
 * registration had been submitted, losing the generated key (2026-10-03).
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const path = require("path");
const fs = require("fs");
const os = require("os");
const {
  PARTNER_README, NETWORK_LINE_MAINNET, NETWORK_LINE_TEST, writePartnerReadme,
} = require(path.resolve(__dirname, "../../../scripts/partner-readme"));

describe("partner bundle README", () => {
  test("names mainnet, and the bundle script swaps in the test network line for a test bundle", () => {
    expect(PARTNER_README.split("\n")).toContain(NETWORK_LINE_MAINNET);
    const bundler = fs.readFileSync(path.resolve(__dirname, "../../../scripts/make-secure-bundle.sh"), "utf8");
    expect(bundler).toContain(`s/^${NETWORK_LINE_MAINNET}$/${NETWORK_LINE_TEST}/`);
  });

  test("tells the partner their classifier key is their own and the node key runs on one machine", () => {
    expect(PARTNER_README).toContain("classifier key in it is\nyours alone");
    expect(PARTNER_README).toContain("metrics token is shared by every node");
    expect(PARTNER_README).toContain("Run the node key on one machine at a time");
    expect(PARTNER_README).toContain("activation\ndate");
  });

  test("renders the reviewed text with its backtick-quoted file names intact", () => {
    expect(PARTNER_README.startsWith("# Your TIP credentials, and how to handle them")).toBe(true);
    expect(PARTNER_README).toContain("Your organization key is a `.tip.json` file that signs content as\nyou");
    expect(PARTNER_README).toContain("## Do not share anything");
    expect(PARTNER_README).toContain("Nobody from The AI Lab will ever ask you for them");
    expect(PARTNER_README).toContain("The `.env` file is your node configuration");
    expect(PARTNER_README).toContain("## If something goes wrong");
    expect(PARTNER_README).toContain("tip@theailab.org");
    expect(PARTNER_README).not.toMatch(/ , /);
  });

  test("writes README.md into the partner root", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tip-partner-readme-"));
    try {
      writePartnerReadme(dir);
      expect(fs.readFileSync(path.join(dir, "README.md"), "utf8")).toBe(PARTNER_README);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  test("both register scripts use the shared module, not a private copy", () => {
    for (const f of ["register-org.js", "register-node.js"]) {
      const src = fs.readFileSync(path.resolve(__dirname, "../../../scripts", f), "utf8");
      expect(src).toMatch(/require\("\.\/partner-readme"\)/);
      expect(src).not.toMatch(/const text = `# /);
    }
  });
});
