#!/usr/bin/env node
/**
 * @file scripts/org-key-handover.js
 * @description Hands an organization key file kept by `register-org.js
 * --no-handover`, with its 12 recovery words, to the VP: prints the handover
 * link for the organization's registered approver and deletes the local copy.
 *
 * An organization that also runs a node keeps its file until the node is
 * registered, because register-node.js cosigns as operator with the file and
 * the words. This script is the step after that.
 *
 *   node scripts/org-key-handover.js \
 *     --key-file generated/<partner>/org/id-<CC>-<id>.tip.json \
 *     --phrase "w1 ... w12" \
 *     --vp-url https://vp.theailab.org \
 *     --vp-file <VP_KEY_FILE> \
 *     --node-url https://node.theailab.org
 *
 * Nothing is sent, and the file stays, unless the words open it, it is an
 * organization key registered through this VP, and the node shows that
 * organization active with the same public key.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const fs = require("fs");
const path = require("path");

const { initCrypto } = require("../shared/crypto");
const { readKeyFile, isPhraseKeyFile } = require("../shared/key-file");
const { toIso } = require("../shared/time");
const recoveryHandover = require("./vp-recovery-handover");
const { getJson } = require("./vp-lab-ledger");

async function fetchIdentity(nodeUrl, tipId) {
  const r = await getJson(`${String(nodeUrl).replace(/\/+$/, "")}/v1/identity/${encodeURIComponent(tipId)}`);
  return r.status === 200 && r.body && r.body.tip_id === tipId ? r.body : null;
}

/**
 * Checks, hands over, then deletes the file. Throws with the file untouched
 * when a check fails or the VP refuses. Resolves to
 * { tipId, orgName, url, expires_at, deleted }.
 */
async function handOverKeyFile({ keyFile, phrase, vpUrl, vp, nodeUrl },
  { send = recoveryHandover.send, lookup = fetchIdentity, unlink = fs.unlinkSync } = {}) {
  recoveryHandover.assertSafeTransport(vpUrl);
  if (!vp || !vp.vp_id || !vp.private_key) throw new Error("the VP key file has no vp_id or private_key");
  if (!nodeUrl) throw new Error("a node URL is required to check the organization on chain");

  const keys = readKeyFile(keyFile, phrase);
  if (!isPhraseKeyFile(keys.doc)) {
    throw new Error(`${keyFile} is not locked with 12 recovery words; only such files can be handed over`);
  }
  if (keys.tip_id_type !== "organization") throw new Error(`${keyFile} is not an organization key file`);
  if (keys.doc.vp_id && keys.doc.vp_id !== vp.vp_id) {
    throw new Error(`${keys.tip_id} was registered through ${keys.doc.vp_id}, not ${vp.vp_id}; use that VP's key and URL`);
  }

  const identity = await lookup(nodeUrl, keys.tip_id);
  if (!identity) throw new Error(`${keys.tip_id} is not on chain at ${nodeUrl}`);
  if (identity.status !== "active") throw new Error(`${keys.tip_id} is ${identity.status} on chain, not active`);
  if (identity.public_key !== keys.public_key) {
    throw new Error(`${keyFile} does not hold the key ${keys.tip_id} has on chain`);
  }

  const orgName = keys.doc.display_name || identity.creator_name;
  const body = recoveryHandover.buildHandover({
    vpId: vp.vp_id,
    orgTipId: keys.tip_id,
    orgName,
    keyFileText: fs.readFileSync(keyFile, "utf8"),
    words: phrase,
  }, vp.private_key);
  const link = await send(vpUrl, body);

  let deleted = true;
  try { unlink(keyFile); } catch { deleted = false; }
  return { tipId: keys.tip_id, orgName, url: link.url, expires_at: link.expires_at, deleted };
}

const T = {
  green: "\x1b[32m", red: "\x1b[31m", yellow: "\x1b[33m", cyan: "\x1b[36m", dim: "\x1b[2m", reset: "\x1b[0m",
};
const ok = (m) => console.log(`${T.green}  ✓${T.reset} ${m}`);
const fail = (m) => console.log(`${T.red}  ✗${T.reset} ${m}`);
const warn = (m) => console.log(`${T.yellow}  !${T.reset} ${m}`);
const label = (k, v) => console.log(`    ${T.dim}${k.padEnd(22)}${T.reset}${v}`);

async function main() {
  const args = process.argv.slice(2);
  const getArg = (name) => {
    const eqHit = args.find(a => a.startsWith(`${name}=`));
    if (eqHit) return eqHit.slice(name.length + 1);
    const idx = args.indexOf(name);
    return idx !== -1 && args[idx + 1] ? args[idx + 1] : null;
  };
  const opts = {
    keyFile: getArg("--key-file"), phrase: getArg("--phrase"), vpUrl: getArg("--vp-url"),
    vpFile: getArg("--vp-file"), nodeUrl: getArg("--node-url"),
  };
  const missing = [["--key-file", opts.keyFile], ["--phrase", opts.phrase], ["--vp-url", opts.vpUrl],
    ["--vp-file", opts.vpFile], ["--node-url", opts.nodeUrl]].filter(([, v]) => !v).map(([k]) => k);
  if (missing.length) {
    fail(`missing ${missing.join(", ")}`);
    console.log("  usage: node scripts/org-key-handover.js --key-file <org .tip.json> --phrase \"w1 ... w12\" " +
      "--vp-url <VP URL> --vp-file <VP key file> --node-url <node URL>");
    process.exit(1);
  }

  await initCrypto();
  const vp = JSON.parse(fs.readFileSync(path.resolve(opts.vpFile), "utf8"));
  const keyFile = path.resolve(opts.keyFile);
  const r = await handOverKeyFile({ keyFile, phrase: opts.phrase, vpUrl: opts.vpUrl, vp, nodeUrl: opts.nodeUrl });

  ok(`Handed over to the VP: ${r.orgName} (${r.tipId})`);
  label("Handover link", r.url);
  label("Link expires", `${toIso(r.expires_at * 1000)} (UTC)`);
  warn("Send this link only to the organization's registered approver, and to no one else.");
  warn("The link opens the key file and the 12 words. Anyone with both can sign as this organization.");
  if (r.deleted) {
    ok(`Local key file deleted: ${keyFile}`);
  } else {
    fail(`Could not delete ${keyFile}`);
    warn("Delete it by hand now. The VP holds the only copy the organization needs.");
  }
  warn("Forget the 12 words: clear them from your shell history.");
}

if (require.main === module) {
  main().then(() => process.exit(0)).catch((err) => {
    fail(err.message);
    warn("Nothing was handed over; the key file is unchanged.");
    process.exit(1);
  });
}

module.exports = { handOverKeyFile, fetchIdentity };
