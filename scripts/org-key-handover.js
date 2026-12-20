#!/usr/bin/env node
/**
 * @file scripts/org-key-handover.js
 * @description Hands an organization's credentials to the VP on one link: the
 * organization key file kept by `register-org.js --no-handover`, its 12
 * recovery words and, for an organization that runs a node, the node key,
 * node.env and the partner README. Prints the link for the organization's
 * registered key holder and deletes the local organization key file.
 *
 * The organization keeps its key file until its node is registered, because
 * register-node.js cosigns as operator with the file and the words. This
 * script is the step after that.
 *
 *   node scripts/org-key-handover.js \
 *     --key-file generated/<partner>/org/id-<CC>-<id>.tip.json \
 *     --phrase "w1 ... w12" \
 *     --node-dir generated/<partner>/node \
 *     --vp-url https://vp.theailab.org \
 *     --vp-file <VP_KEY_FILE> \
 *     --node-url https://node.theailab.org
 *
 * An organization with no node passes --org-only instead of --node-dir.
 * Nothing is sent, and every file stays, unless the words open the key file,
 * it is an organization key registered through this VP, the chain shows the
 * organization active with the same public key and, with --node-dir, the node
 * registered and operated by that organization with its node.env filled in.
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
const { MAINNET_GENESIS_HASH } = require("../shared/constants");
const { PRODUCTION_PATHS } = require("./node-env-template");
const recoveryHandover = require("./vp-recovery-handover");
const { getJson } = require("./vp-lab-ledger");
const { NETWORK_LINE_MAINNET, NETWORK_LINE_TEST } = require("./partner-readme");

const NODE_KEY_RE = /^tip-node-[0-9a-f]{16}\.tip\.json$/;

async function fetchIdentity(nodeUrl, tipId) {
  const r = await getJson(`${String(nodeUrl).replace(/\/+$/, "")}/v1/identity/${encodeURIComponent(tipId)}`);
  if (r.status === 404) return null;
  if (r.status !== 200 || !r.body) throw new Error(`could not read ${tipId} at ${nodeUrl} (HTTP ${r.status})`);
  return r.body.tip_id === tipId ? r.body : null;
}

async function fetchNode(nodeUrl, nodeId) {
  const r = await getJson(`${String(nodeUrl).replace(/\/+$/, "")}/v1/nodes`);
  if (r.status !== 200 || !r.body) throw new Error(`could not read the node list at ${nodeUrl} (HTTP ${r.status})`);
  const list = Array.isArray(r.body) ? r.body : (r.body.nodes || []);
  const node = (Array.isArray(list) ? list : Object.values(list)).find((n) => n && n.node_id === nodeId) || null;
  return { node, genesisHash: r.body.genesis_hash || null };
}

// The last line wins, as with node --env-file and docker compose.
function envValue(envText, key) {
  const all = [...envText.matchAll(new RegExp(`^${key}=(.*)$`, "gm"))];
  return all.length ? all[all.length - 1][1].trim().replace(/^["']|["']$/g, "") : "";
}

// The node's files under the names the partner sees; the README sits in the
// partner folder above node/. Never a genesis: the partner's clone carries mainnet's.
function collectNodeFiles(nodeDir) {
  const names = fs.readdirSync(nodeDir);
  const keys = names.filter((n) => NODE_KEY_RE.test(n));
  const envs = names.filter((n) => n.endsWith(".env"));
  if (keys.length !== 1) throw new Error(`${nodeDir} must hold exactly one tip-node-<id>.tip.json, found ${keys.length}`);
  if (envs.length !== 1) throw new Error(`${nodeDir} must hold exactly one .env file, found ${envs.length}`);
  const keyText = fs.readFileSync(path.join(nodeDir, keys[0]), "utf8");
  let nodeId;
  try { nodeId = JSON.parse(keyText).node_id; } catch { nodeId = null; }
  if (!nodeId) throw new Error(`${keys[0]} is not a node key file`);
  const envText = fs.readFileSync(path.join(nodeDir, envs[0]), "utf8");
  const files = [
    { name: `NODE-KEY__${keys[0]}`, content: keyText },
    { name: "node.env", content: envText },
  ];
  const readme = path.join(path.dirname(path.resolve(nodeDir)), "README.md");
  if (fs.existsSync(readme)) files.push({ name: "README.md", content: fs.readFileSync(readme, "utf8") });
  return { files, nodeId, keyName: keys[0], envText };
}

function checkNodeEnv({ envText, nodeId, keyName }, testNetwork) {
  for (const key of ["TIP_CLASSIFIER_KEY", "TIP_METRICS_TOKEN"]) {
    if (!envValue(envText, key)) throw new Error(`node.env has no ${key}; fill it before handing over`);
  }
  if (envValue(envText, "TIP_NODE_ID") !== nodeId) {
    throw new Error(`node.env names TIP_NODE_ID ${envValue(envText, "TIP_NODE_ID") || "(none)"}, not this node key's ${nodeId}`);
  }
  // The partner places the key here; a node.env written without --production points elsewhere and cannot start.
  const credFile = `${PRODUCTION_PATHS.CREDENTIALS_DIR}/${keyName}`;
  if (envValue(envText, "TIP_NODE_CREDENTIALS_FILE") !== credFile) {
    throw new Error(`node.env reads the node key from ${envValue(envText, "TIP_NODE_CREDENTIALS_FILE") || "(nowhere)"}, ` +
      `not ${credFile}; register the node with --production`);
  }
  if (!testNetwork && envValue(envText, "TIP_METRICS_TOKEN").startsWith("certtest")) {
    throw new Error("node.env carries a test-network metrics token, and the node is on mainnet");
  }
}

// The README is written naming mainnet.
function nameTestNetwork(files) {
  const readme = files.find((f) => f.name === "README.md");
  if (readme) {
    readme.content = readme.content.split("\n").map((l) => (l === NETWORK_LINE_MAINNET ? NETWORK_LINE_TEST : l)).join("\n");
  }
}

/**
 * Checks, hands over, then deletes the organization key file. Throws with every
 * file untouched when a check fails or the VP refuses. Resolves to
 * { tipId, orgName, url, expires_at, deleted, nodeId, nodeFiles, testNetwork }.
 */
async function handOverKeyFile({ keyFile, phrase, vpUrl, vp, nodeUrl, nodeDir = null, orgOnly = false }, {
  send = recoveryHandover.send, lookup = fetchIdentity, lookupNode = fetchNode, unlink = fs.unlinkSync,
} = {}) {
  recoveryHandover.assertSafeTransport(vpUrl);
  if (!vp || !vp.vp_id || !vp.private_key) throw new Error("the VP key file has no vp_id or private_key");
  if (!nodeUrl) throw new Error("a node URL is required to check the organization on chain");
  if (!nodeDir === !orgOnly) {
    throw new Error("pass --node-dir with the registered node's folder, or --org-only for an organization that runs no node");
  }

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

  let node = null;
  let testNetwork = false;
  if (nodeDir) {
    node = collectNodeFiles(nodeDir);
    const { node: onChain, genesisHash } = await lookupNode(nodeUrl, node.nodeId);
    if (!onChain) throw new Error(`${node.nodeId} is not registered at ${nodeUrl}; register the node first, it needs this key file`);
    if (onChain.operated_by !== keys.tip_id) {
      throw new Error(`${node.nodeId} is operated by ${onChain.operated_by || "nobody"}, not ${keys.tip_id}`);
    }
    if (!genesisHash) throw new Error(`${nodeUrl} does not report its genesis_hash, so its network is unknown`);
    testNetwork = genesisHash !== MAINNET_GENESIS_HASH;
    checkNodeEnv(node, testNetwork);
    if (testNetwork) nameTestNetwork(node.files);
  }

  const orgName = keys.doc.display_name || identity.creator_name;
  const body = recoveryHandover.buildHandover({
    vpId: vp.vp_id,
    orgTipId: keys.tip_id,
    orgName,
    keyFileText: fs.readFileSync(keyFile, "utf8"),
    words: phrase,
    nodeFiles: node ? node.files : null,
  }, vp.private_key);
  const link = await send(vpUrl, body);

  let deleted = true;
  try { unlink(keyFile); } catch { deleted = false; }
  return {
    tipId: keys.tip_id, orgName, url: link.url, expires_at: link.expires_at, deleted,
    nodeId: node ? node.nodeId : null, nodeFiles: node ? node.files.map((f) => f.name).sort() : [], testNetwork,
  };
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
    vpFile: getArg("--vp-file"), nodeUrl: getArg("--node-url"), nodeDir: getArg("--node-dir"),
    orgOnly: args.includes("--org-only"),
  };
  const missing = [["--key-file", opts.keyFile], ["--phrase", opts.phrase], ["--vp-url", opts.vpUrl],
    ["--vp-file", opts.vpFile], ["--node-url", opts.nodeUrl]].filter(([, v]) => !v).map(([k]) => k);
  if (missing.length) {
    fail(`missing ${missing.join(", ")}`);
    console.log("  usage: node scripts/org-key-handover.js --key-file <org .tip.json> --phrase \"w1 ... w12\" " +
      "(--node-dir <partner>/node | --org-only) --vp-url <VP URL> --vp-file <VP key file> --node-url <node URL>");
    process.exit(1);
  }

  await initCrypto();
  const vp = JSON.parse(fs.readFileSync(path.resolve(opts.vpFile), "utf8"));
  const keyFile = path.resolve(opts.keyFile);
  const r = await handOverKeyFile({
    keyFile, phrase: opts.phrase, vpUrl: opts.vpUrl, vp, nodeUrl: opts.nodeUrl,
    nodeDir: opts.nodeDir ? path.resolve(opts.nodeDir) : null, orgOnly: opts.orgOnly,
  });

  ok(`Handed over to the VP: ${r.orgName} (${r.tipId})`);
  if (r.nodeId) {
    label("Node files", `${r.nodeFiles.join(", ")} (${r.nodeId})`);
    label("Network", r.testNetwork ? "test network" : "mainnet");
  }
  label("Handover link", r.url);
  label("Link expires", `${toIso(r.expires_at * 1000)} (UTC)`);
  warn("Send this link only to the organization's registered key holder, and to no one else.");
  warn(`It opens everything: the organization key and its 12 words${r.nodeId ? ", and the node's files" : ""}.`);
  if (r.deleted) {
    ok(`Local organization key file deleted: ${keyFile}`);
  } else {
    fail(`Could not delete ${keyFile}`);
    warn("Delete it by hand now. The VP holds the only copy the organization needs.");
  }
  if (r.nodeId) warn(`The node's files stay in ${opts.nodeDir} for the deployment; delete that folder once the node runs.`);
  warn("Forget the 12 words: clear them from your shell history.");
}

if (require.main === module) {
  main().then(() => process.exit(0)).catch((err) => {
    fail(err.message);
    warn("Nothing was handed over; every file is unchanged.");
    process.exit(1);
  });
}

module.exports = { handOverKeyFile, fetchIdentity, fetchNode, collectNodeFiles };
