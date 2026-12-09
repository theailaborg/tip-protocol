#!/usr/bin/env node
/**
 * @file scripts/register-org.js
 * @description Register an ORGANIZATION identity on a TIP network.
 *
 * Generates a fresh ML-DSA-65 keypair, builds the ZK dedup proof from the
 * organization's public registry identifiers, has the founding VP attest the
 * canonical payload, calls the identity endpoint, and writes the credential
 * file the organization needs to sign content.
 *
 * The dedup hash is Poseidon(gov_id, dob, country). For a company those map to
 * its state-issued registration number, its incorporation date and its country
 * of incorporation, which is the same role a government ID plays for a person:
 * unique, permanent, externally verifiable. Get them from the public register
 * (UK: Companies House) and use the number EXACTLY as printed, since a dropped
 * leading zero produces a different identity that can never be reconciled.
 *
 * Usage:
 *   node --experimental-vm-modules scripts/register-org.js \
 *     --name "THE PRESCIENT PACHYDERM LTD" \
 *     --reg-number 16846775 \
 *     --incorporated 2025-11-11 \
 *     --region GB \
 *     --node-url https://node.theailab.org \
 *     --vp-file my-notes/mainnet-prod/tip-vp-US-0e7db4040667073a.tip.json
 *
 * Options:
 *   --name "Legal Name"       Registered legal name (required; orgs must attest one)
 *   --reg-number 16846775     Company registration number (required unless --lab-issued)
 *   --lab-issued              No registry number yet: generate a Lab-issued org ID, reserve
 *                             it in the VP's ledger, register as lab_issued, confirm the
 *                             TIP-ID to the VP. Needs --reason and --vp-url
 *   --reason "text"           Why there is no registry number (recorded by the VP)
 *   --vp-url URL              The VP whose ledger keeps the Lab ID (e.g. https://vp.theailab.org)
 *   --incorporated YYYY-MM-DD Date of incorporation, or of founding for a --lab-issued org (required)
 *   --region GB               ISO-3166-1 alpha-2 country of incorporation (default GB)
 *   --node-url URL            API to register against (default http://localhost:4000)
 *   --vp-file PATH            Founding VP .tip.json. Defaults to the VP found in
 *                             genesis-data/backups, which is the LOCAL/TEST VP.
 *                             Pass the mainnet VP explicitly for mainnet.
 *   --partner SLUG            Partner folder name; org and node runs sharing it land together
 *   --out-dir PATH            Override output dir (default generated/<partner|slug-short-id>/org/)
 *   --dry-run                 Build and print everything, but do not POST
 *
 * Output:
 *   generated/<partner>/org/
 *     └── <tip-id>.tip.json   VP-app export (tip-key-export-v2) + org metadata (mode 0600)
 *
 * The private key is written locally and never transmitted: registration sends
 * only the public key. The file is locked with the incorporation date exactly
 * as the VP app locks a personal download with the date of birth, so it
 * imports into the VP app and is not usable as-is if it leaks. The date is
 * public record, so this is one layer, not the delivery channel. Deliver the file to the organization over a secure
 * channel and have them store it at mode 0600.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 */

"use strict";

try { require("dotenv").config(); } catch { /* dotenv optional */ }

const fs = require("fs");
const path = require("path");
const http = require("http");
const https = require("https");

const { nowIso, nowMs } = require("../shared/time");
const {
  initCrypto,
  generateMLDSAKeypair,
  generateTIPID,
} = require("../shared/crypto");
const { generateDedupProof } = require("../shared/zk");
const { resolveIdScheme, generateLabOrgId, parseLabOrgId } = require("../shared/org-id-schemes");
const labLedger = require("./vp-lab-ledger");
const registerIdentitySchema = require("../node/src/schemas/register-identity");
const { loadVpBackup } = require("./genesis-backups");
const { writePartnerReadme } = require("./partner-readme");
const { KEY_FILE_EXPORT, ORG_ID_BASIS } = require("../shared/constants");
const { datePassword, encryptPrivateKey, readKeyFile } = require("../shared/key-file");

// ─── Terminal colors ──────────────────────────────────────────────────────────
const T = {
  reset: "\x1b[0m", bold: "\x1b[1m", dim: "\x1b[2m",
  green: "\x1b[32m", red: "\x1b[31m", cyan: "\x1b[36m", yellow: "\x1b[33m",
};
const ok = (m) => console.log(`${T.green}  ✓${T.reset} ${m}`);
const fail = (m) => console.log(`${T.red}  ✗${T.reset} ${m}`);
const info = (m) => console.log(`${T.cyan}  ℹ${T.reset} ${m}`);
const warn = (m) => console.log(`${T.yellow}  !${T.reset} ${m}`);
const label = (k, v) => console.log(`    ${T.dim}${k.padEnd(22)}${T.reset}${v}`);

// ─── CLI args ─────────────────────────────────────────────────────────────────
const args = process.argv.slice(2);
function getArg(name, fallback) {
  const eqHit = args.find(a => a.startsWith(`${name}=`));
  if (eqHit) return eqHit.slice(name.length + 1);
  const idx = args.indexOf(name);
  return idx !== -1 && args[idx + 1] ? args[idx + 1] : fallback;
}

const orgName = getArg("--name", null);
const regNumber = getArg("--reg-number", null);
const labIssuedFlag = args.includes("--lab-issued");
const labReason = getArg("--reason", null);
const vpUrl = getArg("--vp-url", null);
const incorporated = getArg("--incorporated", null);
const region = (getArg("--region", "GB") || "GB").toUpperCase();
// Legal form as the jurisdiction names it (private-limited-company, llc, gmbh).
// Deliberately not a fixed enum: forms differ per country and new ones appear.
const orgType = getArg("--org-type", null);
const nodeUrl = getArg("--node-url", "http://localhost:4000");
const vpFile = getArg("--vp-file", null);
const outDirOverride = getArg("--out-dir", null);
// Group outputs by PARTNER, not by artifact type: org and node keys for the
// same partner belong together (they ship in one bundle). --partner names the
// folder; without it the org name slug is used.
const partnerSlug = getArg("--partner", null);
const dryRun = args.includes("--dry-run");

function slugify(s) {
  return String(s).toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "") || "org";
}


// ─── HTTP helper ──────────────────────────────────────────────────────────────
function post(url, body) {
  return new Promise((resolve, reject) => {
    const parsed = new URL(url);
    const lib = parsed.protocol === "https:" ? https : http;
    const payload = JSON.stringify(body);
    const req = lib.request({
      hostname: parsed.hostname,
      port: parsed.port,
      path: parsed.pathname,
      method: "POST",
      headers: { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(payload) },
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
    req.on("error", reject);
    req.write(payload);
    req.end();
  });
}

async function main() {
  console.log(`\n${T.bold}Register organization identity${T.reset}\n`);

  // 1. Validate inputs up front: the dedup inputs are permanent, so a typo
  //    here mints an identity that can never be reconciled with the real one.
  const missing = [];
  if (!orgName) missing.push("--name");
  if (!regNumber && !labIssuedFlag) missing.push("--reg-number (or --lab-issued)");
  if (labIssuedFlag && !labReason) missing.push("--reason");
  if (labIssuedFlag && !vpUrl) missing.push("--vp-url");
  if (!incorporated) missing.push("--incorporated");
  if (missing.length) {
    fail(`missing required: ${missing.join(", ")}`);
    console.log("\n  see the header of this file for usage\n");
    process.exit(1);
  }
  if (regNumber && labIssuedFlag) {
    fail("pass --reg-number or --lab-issued, not both: an organization has one identifier at registration");
    process.exit(1);
  }
  if (!/^\d{4}-\d{2}-\d{2}$/.test(incorporated)) {
    fail(`--incorporated must be YYYY-MM-DD, got: ${incorporated}`);
    process.exit(1);
  }
  if (!/^[A-Z]{2}$/.test(region)) {
    fail(`--region must be a 2-letter ISO country code, got: ${region}`);
    process.exit(1);
  }

  // Jurisdiction gate. Runs before any keypair or proof work so a wrong
  // identifier costs nothing; past this point the inputs are permanent.
  let scheme;
  try {
    scheme = labIssuedFlag ? parseLabOrgId(generateLabOrgId(region), region) : resolveIdScheme(region, regNumber);
  } catch (err) {
    fail(err.message);
    process.exit(1);
  }
  const labIssued = scheme.key === "lab";
  ok(`${region} identifier: ${scheme.name} (${labIssued ? scheme.display : scheme.normalized})`);
  if (labIssued) warn("Lab-issued: not a government registration. Reserved in the VP's ledger before registering.");

  await initCrypto();

  // 2. VP key. Defaults to the backups dir, which on a dev machine is the
  //    TEST VP: registering against mainnet with it fails the founding-VP
  //    check, so mainnet runs must pass --vp-file explicitly.
  let vp;
  if (vpFile) {
    vp = JSON.parse(fs.readFileSync(path.resolve(vpFile), "utf8"));
    if (!vp.private_key || !vp.public_key) throw new Error(`${vpFile} is not a VP keypair file`);
  } else {
    vp = loadVpBackup();
    warn("no --vp-file given, using the VP in genesis-data/backups (local/test VP)");
  }
  ok(`Approving VP: ${vp.vp_id}`);

  // 3. Keypair + derived TIP-ID.
  const keypair = generateMLDSAKeypair();
  const tipId = generateTIPID(region, keypair.publicKey);
  ok(`Keypair generated: ${tipId}`);

  // 4. Dedup proof over the public registry identifiers.
  info("Generating ZK dedup proof (Groth16)...");
  const { dedup_hash: dedupHash, proof: zkProof } =
    await generateDedupProof(scheme.normalized, incorporated, region);
  ok(`Dedup hash: ${String(dedupHash).slice(0, 24)}...`);

  // 5. Canonical payload, attested by the VP.
  const idFields = {
    region,
    public_key: keypair.publicKey,
    dedup_hash: dedupHash,
    zk_proof: zkProof,
    verification_tier: "T1",
    vp_id: vp.vp_id,
    tip_id_type: "organization",
    creator_name: orgName,
    ...(orgType ? { org_type: orgType } : {}),
    ...(labIssued ? { org_id_basis: ORG_ID_BASIS.LAB_ISSUED } : {}),
  };
  const canonicalPayload = registerIdentitySchema.buildSigningPayload(idFields);
  const vpSignature = registerIdentitySchema.sign(canonicalPayload, vp.private_key);
  ok("VP attestation signed");

  console.log("");
  label("Organization", orgName);
  label("TIP-ID", tipId);
  label("Region", region);
  label("Reg number", `${labIssued ? scheme.display : scheme.normalized} (${scheme.name})`);
  label(labIssued ? "Founded" : "Incorporated", incorporated);
  if (labIssued) label("On-chain flag", ORG_ID_BASIS.LAB_ISSUED);
  if (labIssued) label("VP ledger", `${vpUrl} (reserve, then confirm the TIP-ID)`);
  label("Org type", orgType || "(none)");
  label("Target", nodeUrl);
  console.log("");

  if (dryRun) {
    if (labIssued) warn("--dry-run: the VP was not contacted; the real run generates a new Lab ID, like the TIP-ID");
    warn("--dry-run: nothing was registered and no files were written");
    return;
  }

  // Reserve first: the VP must hold every Lab ID that reaches the chain, since
  // org key recovery needs it. An unreachable or refusing VP stops the run here.
  if (labIssued) {
    info(`Reserving ${scheme.display} in the VP ledger...`);
    try {
      await labLedger.reserve(vpUrl, labLedger.buildReservation({
        labId: scheme.display, orgName, region, foundedOn: incorporated,
        reason: labReason, vpId: vp.vp_id, nodeUrl,
      }, vp.private_key));
      ok("Reserved in the VP ledger");
    } catch (err) {
      fail(`VP ledger refused or unreachable, nothing registered: ${err.message}`);
      if (err.data) console.error("  ", JSON.stringify(err.data, null, 2));
      process.exit(1);
    }
  }

  // 6. Register.
  info("Registering...");
  let result;
  try {
    const response = await post(`${nodeUrl}/v1/identity/register`, {
      ...idFields,
      vp_signature: vpSignature,
    });
    result = response.data || response;
    ok(`Registered: ${result.tip_id}`);
    label("Confirmation", result.confirmation || "registered");
  } catch (err) {
    fail(`Registration failed: ${err.message}`);
    if (err.data) console.error("  ", JSON.stringify(err.data, null, 2));
    if (labIssued) {
      warn(`${scheme.display} stays reserved in the VP ledger with no TIP-ID. If it has not committed after 10 minutes, void it:`);
      console.log(`    node --experimental-vm-modules scripts/lab-org-id.js --void ${scheme.display} --founded ${incorporated} --reason "registration failed" --vp-file <VP_KEY_FILE> --vp-url ${vpUrl} --node-url ${nodeUrl}`);
    }
    process.exit(1);
  }

  // 7. Credential file for delivery.
  const shortId = String(result.tip_id || tipId)
    .replace(/^tip:\/\/id\//, "").replace(/[^a-zA-Z0-9]/g, "").slice(0, 12) || "unknown";
  const partnerRoot = path.resolve(`./generated/${partnerSlug || `${slugify(orgName)}-${shortId}`}`);
  const outDir = path.resolve(outDirOverride || path.join(partnerRoot, "org"));
  fs.mkdirSync(outDir, { recursive: true });
  if (!outDirOverride) writePartnerReadme(partnerRoot);

  const fileName = String(result.tip_id || tipId)
    .replace(/^tip:\/\//, "").replace(/[^a-zA-Z0-9-]/g, "-").replace(/-+/g, "-") + ".tip.json";
  const finalTipId = result.tip_id || tipId;
  // Same envelope as the VP app's download, locked with the incorporation
  // date, so the organization imports it there the way a person imports theirs.
  const tipJson = JSON.stringify({
    version: KEY_FILE_EXPORT.VERSION,
    tipId: finalTipId,
    publicKey: keypair.publicKey,
    encrypted: encryptPrivateKey(keypair.privateKey, datePassword(incorporated)),
    algorithm: KEY_FILE_EXPORT.ALGORITHM,
    sigAlgorithm: KEY_FILE_EXPORT.SIG_ALGORITHM,
    tip_id_type: "organization",
    vp_id: vp.vp_id,
    display_name: orgName,
    region,
    // Recorded so the dedup inputs stay auditable: they cannot be recovered
    // from the hash, and re-deriving them wrongly would mint a second identity.
    // The canonical value is what was hashed; the as-provided form is kept so a
    // later audit can read it back against the certificate it was copied from.
    registration_number: scheme.normalized,
    registration_number_as_provided: labIssued ? scheme.display : regNumber,
    registration_scheme: scheme.name,
    ...(labIssued ? { org_id_basis: ORG_ID_BASIS.LAB_ISSUED, lab_org_id: scheme.display, vp_ledger: vpUrl } : {}),
    incorporated,
    dedup_hash: dedupHash,
    registered_at: result.registered_at || nowMs(),
    registered_on: nodeUrl,
    exportedAt: nowIso(),
    warning: "Locked with the date of incorporation (MM/DD/YYYY, as registered). There is no recovery if it is lost.",
  }, null, 2);
  const credPath = path.join(outDir, fileName);
  fs.writeFileSync(credPath, tipJson, { mode: 0o600 });

  // Prove the file on disk opens with the date before anyone relies on it.
  const reread = readKeyFile(credPath, datePassword(incorporated));
  if (reread.private_key !== keypair.privateKey || reread.public_key !== keypair.publicKey || reread.tip_id !== finalTipId) {
    throw new Error(`${credPath} did not decrypt back to the generated keypair`);
  }

  if (labIssued) {
    const retry = `node scripts/lab-org-id.js --confirm --key-file ${credPath} --vp-file <VP_KEY_FILE> --vp-url ${vpUrl} --node-url ${nodeUrl}`;
    info("Waiting for the registration to commit before confirming it to the VP...");
    let onChain = false;
    try {
      onChain = await labLedger.waitForIdentity(nodeUrl, finalTipId);
    } catch (err) {
      warn(`Could not check the chain: ${err.message}`);
    }
    if (!onChain) {
      warn(`${finalTipId} is not on chain yet, so the VP was not told. Once it is, confirm with:`);
      console.log(`    ${retry}`);
      warn("If it never commits, void the reservation after 10 minutes (lab-org-id.js --void).");
    } else {
      try {
        await labLedger.confirm(vpUrl, labLedger.buildConfirmation({
          labId: scheme.display, tipId: finalTipId, dedupHash, vpId: vp.vp_id,
        }, vp.private_key));
        ok(`Committed on chain; VP ledger confirmed: ${scheme.display} -> ${finalTipId}`);
      } catch (err) {
        warn(`Committed, but the VP ledger did not confirm (${err.message}). Re-send with:`);
        console.log(`    ${retry}`);
      }
    }
  }

  console.log("");
  ok(`Credential: ${credPath}`);
  ok(`Verified: decrypts with the incorporation date (${incorporated}), imports into the VP app as ${finalTipId}`);
  warn("Contains the PRIVATE key, locked only with a public date. Deliver over a secure channel, never chat or email.");
  warn("Recipient should store it at mode 0600; anyone holding it and the date can sign as this organization.");
  console.log("");
}

// snarkjs leaves worker handles open after proving, so the event loop never
// drains on its own: exit explicitly or the script hangs after finishing.
main().then(() => process.exit(0)).catch((err) => {
  fail(err.message);
  if (err.stack) console.error(err.stack.split("\n").slice(1, 4).join("\n"));
  process.exit(1);
});
