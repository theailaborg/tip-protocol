#!/usr/bin/env node
/**
 * @file scripts/lab-org-id.js
 * @description Issue or check a Lab-issued org ID (for an organization with no
 * registry number yet). On mainnet the VP issues these and records them in its
 * ledger; this script is for the test network and for checking an ID by hand.
 *
 * Usage:
 *   node scripts/lab-org-id.js --region US                      issue a new ID
 *   node scripts/lab-org-id.js --region US --check TIPORG-US-…  validate one
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const { generateLabOrgId, parseLabOrgId } = require("../shared/org-id-schemes");

const args = process.argv.slice(2);
function getArg(name) {
  const idx = args.indexOf(name);
  return idx !== -1 && args[idx + 1] ? args[idx + 1] : null;
}

const region = getArg("--region");
const check = getArg("--check");

try {
  if (!region) throw new Error("--region <ISO-2> is required");
  if (check) {
    const parsed = parseLabOrgId(check, region);
    console.log(`valid: ${parsed.display} (hashed as ${parsed.normalized})`);
  } else {
    console.log(generateLabOrgId(region));
    console.error("Record it in the VP's Lab-issued org ID ledger before registering with it.");
  }
} catch (err) {
  console.error(err.message);
  process.exit(1);
}
