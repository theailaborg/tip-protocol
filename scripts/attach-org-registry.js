#!/usr/bin/env node
/**
 * @file scripts/attach-org-registry.js
 * @description Attach a lab_issued organization's real registry number to its
 * existing TIP-ID (ORG_REGISTRY_ATTACHED). Builds the dedup proof from the new
 * number, signs as the VP that registered the org, cosigns with the org's key
 * file, and submits. The TIP-ID, keys and node links do not change; the org's
 * org_id_basis becomes "registry" and its Lab-issued hash stays reserved.
 *
 * Usage:
 *   node --experimental-vm-modules scripts/attach-org-registry.js \
 *     --tip-id tip://id/US-0123456789abcdef \
 *     --reg-number 32-0727201 \
 *     --incorporated 2027-02-01 \
 *     --region US \
 *     --org-key-file generated/<partner>/org/<tip-id>.tip.json \
 *     --org-key-phrase "word1 word2 ... word12" \
 *     --node-url https://node.theailab.org \
 *     --vp-file <VP_KEY_FILE> \
 *     --dry-run
 *
 * Options:
 *   --tip-id           The lab_issued organization (required)
 *   --reg-number       The registry number it now has (required, except a PAN-only Indian organization)
 *   --pan              India only, required there: the organization's PAN; a company (4th letter C)
 *                      also passes its CIN (its identity) and an LLP its LLPIN (checked; see register-org.js)
 *   --partnership-firm India only: the PAN (4th letter F) is a partnership firm's, not an LLP's
 *   --incorporated     Its incorporation date on that registry, YYYY-MM-DD (required)
 *   --region           ISO-3166-1 alpha-2 country of that registry (required)
 *   --org-key-file     The org's .tip.json key file (required; it cosigns)
 *   --org-key-phrase   The 12-word recovery phrase that locks the key file (tip-key-export-v3)
 *   --org-key-date     For an older tip-key-export-v2 file only: the founding date it is locked with.
 *                      One of --org-key-phrase or --org-key-date is required
 *   --vp-file          Key file of the VP that registered the org (required)
 *   --node-url         API to submit to (default http://localhost:4000)
 *   --dry-run          Build, sign and print everything, but do not POST
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

try { require("dotenv").config(); } catch { /* dotenv optional */ }

const fs = require("fs");
const path = require("path");
const http = require("http");
const https = require("https");

const { initCrypto } = require("../shared/crypto");
const { generateDedupProof } = require("../shared/zk");
const { resolveOrgId } = require("../shared/org-id-schemes");
const { findRegistered } = require("./org-dedup-check");
const { datePassword, readKeyFile } = require("../shared/key-file");
const attachSchema = require("../node/src/schemas/org-registry-attached");

const T = { reset: "\x1b[0m", dim: "\x1b[2m", green: "\x1b[32m", red: "\x1b[31m", cyan: "\x1b[36m", yellow: "\x1b[33m" };
const ok = (m) => console.log(`${T.green}  ✓${T.reset} ${m}`);
const fail = (m) => console.log(`${T.red}  ✗${T.reset} ${m}`);
const info = (m) => console.log(`${T.cyan}  ℹ${T.reset} ${m}`);
const warn = (m) => console.log(`${T.yellow}  !${T.reset} ${m}`);
const label = (k, v) => console.log(`    ${T.dim}${k.padEnd(22)}${T.reset}${v}`);

const args = process.argv.slice(2);
function getArg(name, fallback = null) {
  const eqHit = args.find(a => a.startsWith(`${name}=`));
  if (eqHit) return eqHit.slice(name.length + 1);
  const idx = args.indexOf(name);
  return idx !== -1 && args[idx + 1] ? args[idx + 1] : fallback;
}

const tipId = getArg("--tip-id");
const regNumber = getArg("--reg-number");
const pan = getArg("--pan");
const partnershipFirm = args.includes("--partnership-firm");
const incorporated = getArg("--incorporated");
const region = (getArg("--region") || "").toUpperCase();
const orgKeyFile = getArg("--org-key-file");
const orgKeyDate = getArg("--org-key-date");
const orgKeyPhrase = getArg("--org-key-phrase");
const vpFile = getArg("--vp-file");
const nodeUrl = getArg("--node-url", "http://localhost:4000");
const dryRun = args.includes("--dry-run");

function post(url, body) {
  return new Promise((resolve, reject) => {
    const parsed = new URL(url);
    const lib = parsed.protocol === "https:" ? https : http;
    const payload = JSON.stringify(body);
    const req = lib.request({
      hostname: parsed.hostname, port: parsed.port, path: parsed.pathname, method: "POST",
      headers: { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(payload) },
      timeout: 30000,
    }, (res) => {
      let data = "";
      res.on("data", c => { data += c; });
      res.on("end", () => {
        let parsedBody = null;
        try { parsedBody = JSON.parse(data); } catch { /* non-JSON error body */ }
        if (res.statusCode >= 200 && res.statusCode < 300) return resolve(parsedBody);
        const err = new Error(`HTTP ${res.statusCode}`);
        err.data = parsedBody || data;
        reject(err);
      });
    });
    req.on("timeout", () => req.destroy(new Error("node did not answer within 30 s; check GET /v1/identity/:tipId before retrying")));
    req.on("error", reject);
    req.write(payload);
    req.end();
  });
}

async function main() {
  console.log("\nAttach a registry number to a lab_issued organization\n");

  const missing = ["--tip-id", "--incorporated", "--region", "--org-key-file", "--vp-file"]
    .filter(f => !getArg(f));
  if (!regNumber && !pan) missing.push("--reg-number (or --pan for India)");
  if (!orgKeyPhrase && !orgKeyDate) missing.push("--org-key-phrase (or --org-key-date for an older file)");
  if (missing.length) {
    fail(`missing required: ${missing.join(", ")}`);
    process.exit(1);
  }
  if (!/^\d{4}-\d{2}-\d{2}$/.test(incorporated)) {
    fail(`--incorporated must be YYYY-MM-DD, got: ${incorporated}`);
    process.exit(1);
  }
  if (orgKeyPhrase && orgKeyDate) {
    fail("pass --org-key-phrase or --org-key-date, not both");
    process.exit(1);
  }

  // The new number gets the same jurisdiction gate as a first registration.
  let scheme;
  try {
    scheme = resolveOrgId(region, { regNumber, pan, partnershipFirm });
  } catch (err) {
    fail(err.message);
    process.exit(1);
  }
  ok(`${region} identifier: ${scheme.name} (${scheme.normalized})`);

  await initCrypto();

  const org = readKeyFile(path.resolve(orgKeyFile), orgKeyPhrase || datePassword(orgKeyDate));
  if (org.tip_id !== tipId) {
    fail(`${orgKeyFile} belongs to ${org.tip_id}, not ${tipId}`);
    process.exit(1);
  }
  ok(`Org key file opened: ${org.tip_id}`);

  const vp = JSON.parse(fs.readFileSync(path.resolve(vpFile), "utf8"));
  if (!vp.private_key || !vp.vp_id) throw new Error(`${vpFile} is not a VP keypair file`);
  ok(`Signing VP: ${vp.vp_id} (must be the VP that registered the org)`);

  info("Generating ZK dedup proof (Groth16)...");
  const { dedup_hash: dedupHash, proof: zkProof } = await generateDedupProof(scheme.normalized, incorporated, region);
  ok(`Dedup hash: ${String(dedupHash).slice(0, 24)}...`);

  // None of the organization's numbers may already back an identity.
  const ids = [scheme.normalized, ...scheme.checkIds];
  let hits;
  try {
    hits = await findRegistered({ ids, incorporated, region, nodeUrl, knownHashes: { [scheme.normalized]: dedupHash } });
  } catch (err) {
    if (!dryRun) {
      fail(`${err.message}; nothing submitted`);
      process.exit(1);
    }
    warn(`--dry-run: ${err.message}`);
  }
  if (hits && hits.length) {
    for (const h of hits) fail(`${h.id} already backs ${h.tipId}`);
    process.exit(1);
  }
  if (hits) ok(`Not registered yet: ${ids.join(", ")}`);

  const body = { tip_id: tipId, dedup_hash: dedupHash, vp_id: vp.vp_id, zk_proof: zkProof };
  const payload = attachSchema.buildSigningPayload(body);
  const vpSignature = attachSchema.sign(payload, vp.private_key);
  const orgSignature = attachSchema.sign(payload, org.private_key);
  ok("VP signature and organization cosignature created");

  console.log("");
  label("Organization", tipId);
  label("Reg number", `${scheme.normalized} (${scheme.name})`);
  if (scheme.checkIds.length) label("Also holds", scheme.checkIds.join(", "));
  label("Incorporated", incorporated);
  label("Region", region);
  label("Target", nodeUrl);
  console.log("");

  if (dryRun) {
    warn("--dry-run: nothing was submitted");
    return;
  }

  info("Submitting...");
  try {
    const res = await post(`${nodeUrl}/v1/identity/${encodeURIComponent(tipId)}/registry`, {
      ...body, vp_signature: vpSignature, org_signature: orgSignature,
    });
    const result = (res && res.data) || res;
    ok(`Proposed: ${result.tx_id}`);
    label("Confirmation", result.confirmation || "proposed");
  } catch (err) {
    fail(`Attach failed: ${err.message}`);
    if (err.data) console.error("  ", JSON.stringify(err.data, null, 2));
    process.exit(1);
  }
  warn("Record the registry number and date in the VP's Lab-issued org ID ledger (registry_attached_at).");
  console.log("");
}

// snarkjs leaves worker handles open after proving: exit explicitly.
main().then(() => process.exit(0)).catch((err) => {
  fail(err.message);
  process.exit(1);
});
