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
 *   --reg-number 16846775     Company registration number (required unless --lab-issued, or a
 *                             PAN-only Indian organization)
 *   --pan ABCFD1234E          India only, required there: the organization's PAN. A company
 *                             (4th letter C) also passes its CIN, which becomes its identity; an
 *                             LLP passes its LLPIN, which is checked; any other organization's
 *                             identity is the PAN.
 *                             Every number given is checked against the node first
 *   --partnership-firm        India only: a PAN with 4th letter F is a partnership firm, not an
 *                             LLP (check "Partnership" on the GST portal). Never a GSTIN
 *   --lab-issued              No registry number yet: generate a Lab-issued org ID, reserve
 *                             it in the VP's ledger, register as lab_issued, confirm the
 *                             TIP-ID to the VP. Needs --vp-url
 *   --vp-url URL              The VP that receives the key file handover and, with
 *                             --lab-issued, keeps the Lab ID (e.g. https://vp.theailab.org).
 *                             Required unless --no-handover
 *   --no-handover             Keep the key file here and print the 12 words once instead of
 *                             handing both to the VP. Use it when the organization also runs
 *                             a node: register-node.js needs both, then org-key-handover.js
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
 *     └── <tip-id>.tip.json   Key file (tip-key-export-v3) + org metadata (mode 0600)
 *
 * Registration sends only the public key. The key file is locked with a fresh
 * 12-word recovery phrase and never carries the date of incorporation or
 * founding; that date is used only for the dedup proof and the Lab ledger.
 *
 * Handover (the default). Once the file is written and proven to open with the
 * words, the script sends the file and the words, signed with the VP key, to
 * the VP (POST <vp-url>/api/recovery/handover). The VP answers with a handover
 * link and its expiry. Send that link only to the organization's registered
 * approver. The script then deletes its local copy of the key file and does not
 * print the words.
 *
 * If the handover fails, the file stays here and the words are printed once.
 * With --no-handover the same happens on purpose: register the organization's
 * node with the file and the words, then hand both to the VP with
 * scripts/org-key-handover.js. Without a VP, deliver the file over a secure
 * channel and the words separately, never in the same message, bundle or folder,
 * and have the organization store the file at mode 0600.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 */

"use strict";

try { require("dotenv").config(); } catch { /* dotenv optional */ }

const fs = require("fs");
const path = require("path");
const http = require("http");
const https = require("https");

const { nowIso, nowMs, toIso } = require("../shared/time");
const {
  initCrypto,
  generateMLDSAKeypair,
  generateTIPID,
} = require("../shared/crypto");
const { generateDedupProof } = require("../shared/zk");
const { resolveOrgId, generateLabOrgId, parseLabOrgId } = require("../shared/org-id-schemes");
const { findRegistered } = require("./org-dedup-check");
const labLedger = require("./vp-lab-ledger");
const registerIdentitySchema = require("../node/src/schemas/register-identity");
const { loadVpBackup } = require("./genesis-backups");
const { writePartnerReadme } = require("./partner-readme");
const { ORG_ID_BASIS } = require("../shared/constants");
const { generatePhrase, readKeyFile } = require("../shared/key-file");
const { buildOrgKeyFile } = require("./org-key-file");
const recoveryHandover = require("./vp-recovery-handover");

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
const pan = getArg("--pan", null);
const partnershipFirm = args.includes("--partnership-firm");
const labIssuedFlag = args.includes("--lab-issued");
const vpUrl = getArg("--vp-url", null);
const handover = !args.includes("--no-handover");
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
  if (!regNumber && !pan && !labIssuedFlag) missing.push("--reg-number (or --pan for India, or --lab-issued)");
  if (labIssuedFlag && !vpUrl) missing.push("--vp-url");
  else if (handover && !vpUrl) missing.push("--vp-url (for the key file handover, or pass --no-handover)");
  if (!incorporated) missing.push("--incorporated");
  if (missing.length) {
    fail(`missing required: ${missing.join(", ")}`);
    console.log("\n  see the header of this file for usage\n");
    process.exit(1);
  }
  if ((regNumber || pan || partnershipFirm) && labIssuedFlag) {
    fail("pass --reg-number / --pan / --partnership-firm or --lab-issued, not both: an organization has one identifier at registration");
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
  if (handover) {
    try {
      recoveryHandover.assertSafeTransport(vpUrl);
    } catch (err) {
      fail(err.message);
      process.exit(1);
    }
  }

  // Jurisdiction gate. Runs before any keypair or proof work so a wrong
  // identifier costs nothing; past this point the inputs are permanent.
  let scheme;
  try {
    scheme = labIssuedFlag
      ? parseLabOrgId(generateLabOrgId(region), region)
      : resolveOrgId(region, { regNumber, pan, partnershipFirm });
  } catch (err) {
    fail(err.message);
    process.exit(1);
  }
  const labIssued = scheme.key === "lab";
  // The key file keeps the number as typed; a PAN-only organization typed no --reg-number.
  const idAsProvided = scheme.key === "pan" ? pan : regNumber;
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

  // 4b. None of the organization's numbers may already back an identity.
  if (!labIssued) {
    const ids = [scheme.normalized, ...scheme.checkIds];
    let hits;
    try {
      hits = await findRegistered({ ids, incorporated, region, nodeUrl, knownHashes: { [scheme.normalized]: dedupHash } });
    } catch (err) {
      if (!dryRun) {
        fail(`${err.message}; nothing registered`);
        process.exit(1);
      }
      warn(`--dry-run: ${err.message}`);
    }
    if (hits && hits.length) {
      for (const h of hits) fail(`${h.id} already backs ${h.tipId}`);
      process.exit(1);
    }
    if (hits) ok(`Not registered yet: ${ids.join(", ")}`);
  }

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

  // Build a throwaway key file now, so the guard that keeps the date out of it
  // fails here, before anything is registered, and not after (losing the key).
  try {
    buildOrgKeyFile({
      tipId, keypair, phrase: generatePhrase(), incorporated, vpId: vp.vp_id, orgName, region,
      scheme, regNumber: idAsProvided, labIssued, vpUrl, dedupHash, registeredAt: nowMs(), registeredOn: nodeUrl, exportedAt: nowIso(),
    });
  } catch (err) {
    fail(`Key file check failed, nothing registered: ${err.message}`);
    process.exit(1);
  }

  console.log("");
  label("Organization", orgName);
  label("TIP-ID", tipId);
  label("Region", region);
  label("Reg number", `${labIssued ? scheme.display : scheme.normalized} (${scheme.name})`);
  if (scheme.checkIds && scheme.checkIds.length) label("Also holds", scheme.checkIds.join(", "));
  label(labIssued ? "Founded" : "Incorporated", incorporated);
  if (labIssued) label("On-chain flag", ORG_ID_BASIS.LAB_ISSUED);
  if (labIssued) label("VP ledger", `${vpUrl} (reserve, then confirm the TIP-ID)`);
  label("Key file handover", handover ? `${vpUrl}${recoveryHandover.HANDOVER_PATH}` : "off (--no-handover): file kept here, words printed once");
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
        vpId: vp.vp_id, nodeUrl,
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
      console.log(`    node --experimental-vm-modules scripts/lab-org-id.js --void ${scheme.display} --founded ${incorporated} --vp-file <VP_KEY_FILE> --vp-url ${vpUrl} --node-url ${nodeUrl}`);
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
  // Same envelope as the VP app's download, locked with a recovery phrase
  // instead of a date. The phrase is never written to disk, and the date of
  // incorporation or founding never goes into the file.
  const phrase = generatePhrase();
  const { keyFileText } = buildOrgKeyFile({
    tipId: finalTipId,
    keypair,
    phrase,
    incorporated,
    vpId: vp.vp_id,
    orgName,
    region,
    scheme,
    regNumber: idAsProvided,
    labIssued,
    vpUrl,
    dedupHash,
    registeredAt: result.registered_at || nowMs(),
    registeredOn: nodeUrl,
    exportedAt: nowIso(),
  });
  const credPath = path.join(outDir, fileName);
  fs.writeFileSync(credPath, keyFileText, { mode: 0o600 });

  // Prove the file on disk opens with the phrase before anyone relies on it.
  const reread = readKeyFile(credPath, phrase);
  if (reread.private_key !== keypair.privateKey || reread.public_key !== keypair.publicKey || reread.tip_id !== finalTipId) {
    throw new Error(`${credPath} did not decrypt back to the generated keypair`);
  }
  const writtenText = fs.readFileSync(credPath, "utf8");

  if (labIssued) {
    // Needs no key file, so it still works after the handover deletes it.
    const retry = `node scripts/lab-org-id.js --confirm --lab-id ${scheme.display} --tip-id ${finalTipId} --dedup-hash ${dedupHash} --vp-file <VP_KEY_FILE> --vp-url ${vpUrl} --node-url ${nodeUrl}`;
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
  ok(`Verified: opens with its 12 recovery words as ${finalTipId}`);

  // 8. Handover: the VP keeps the file and the words behind a link for the
  //    organization's registered approver, and the local copy is deleted.
  let handedOver = null;
  if (handover) {
    info("Handing the key file and its recovery words to the VP...");
    try {
      handedOver = await recoveryHandover.send(vpUrl, recoveryHandover.buildHandover({
        vpId: vp.vp_id, orgTipId: finalTipId, orgName, keyFileText: writtenText, words: phrase,
      }, vp.private_key));
    } catch (err) {
      fail(`Handover did not happen: ${err.message}`);
      if (err.data) console.error("  ", JSON.stringify(err.data, null, 2));
    }
  }

  if (handedOver) {
    console.log("");
    ok("Handed over to the VP");
    label("Handover link", handedOver.url);
    label("Link expires", `${toIso(handedOver.expires_at * 1000)} (UTC)`);
    warn("Send this link only to the organization's registered approver, and to no one else.");
    warn("The link opens the key file and the 12 words. Anyone with both can sign as this organization.");
    try {
      fs.unlinkSync(credPath);
      ok(`Local key file deleted: ${credPath}`);
    } catch (err) {
      fail(`Could not delete ${credPath}: ${err.message}`);
      warn("Delete it by hand now. The VP holds the only copy the organization needs.");
    }
    console.log("");
    return;
  }

  if (handover) {
    warn("The handover did not happen, so the key file stays here and the words are shown below once.");
    warn("Retry with org-key-handover.js (below) once the VP answers.");
  }
  console.log("");
  console.log(`${T.bold}  Recovery phrase. Shown once, saved nowhere.${T.reset}`);
  phrase.split(" ").forEach((w, i) => console.log(`    ${String(i + 1).padStart(2)}. ${w}`));
  console.log("");
  warn("Write these 12 words down now. Without them the file can never be opened.");
  warn("Never send them in the same message, bundle or folder, and never save them next to the file.");
  warn("Anyone holding the file and the words can sign as this organization.");
  console.log("");
  const keyRel = path.relative(process.cwd(), credPath);
  const nodeRel = path.join(path.dirname(path.dirname(keyRel)), "node");
  // register-node.js writes into generated/<--partner>/node, so it needs the same --partner.
  const partnerFlag = outDirOverride ? "" : ` --partner ${path.basename(partnerRoot)}`;
  info("If the organization runs a node, register it with these flags:");
  console.log(`   ${partnerFlag} --operated-by "${finalTipId}" --operator-key-file ${keyRel} --operator-key-phrase "<the 12 words>"`);
  info("Then fill node.env and hand everything to the VP on one link for the key holder:");
  console.log(`    node scripts/org-key-handover.js --key-file ${keyRel} --phrase "<the 12 words>" \\`);
  console.log(`      --node-dir ${nodeRel} --vp-url ${vpUrl || "<VP_URL>"} --vp-file <VP_KEY_FILE> --node-url ${nodeUrl}`);
  info("An organization that runs no node uses --org-only instead of --node-dir.");
  console.log("");
}

// snarkjs leaves worker handles open after proving, so the event loop never
// drains on its own: exit explicitly or the script hangs after finishing.
main().then(() => process.exit(0)).catch((err) => {
  fail(err.message);
  if (err.stack) console.error(err.stack.split("\n").slice(1, 4).join("\n"));
  process.exit(1);
});
