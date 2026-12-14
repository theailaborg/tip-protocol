/**
 * A single TIP node on this machine for the adoption test.
 *
 * It serves the node's own HTTP API (node/src/api.js createApp) over an
 * in-memory DAG, with the node's own commit handler, so the agent code can
 * read identities, key history and revocations exactly as it would from a
 * real node. Consensus is replaced by a queue the test commits on demand;
 * nothing here talks to the network.
 *
 *   node examples/agentic-provenance/local_tip_node.js [port]
 *
 * Prints one line, `READY <port>`, once it is listening.
 *
 * The routes under /_harness/ exist only for the test. They do what a
 * Verification Provider and the user's wallet would do outside the node:
 * seed an identity row (as the node's own tests do), sign a key rotation
 * with the old key, sign a revocation as the VP, and commit what is queued.
 * Rotations and revocations are then sent through the node's public
 * endpoints, the same path a real client uses.
 *
 * License: TIPCL-1.0 (see LICENSE.txt at the repository root).
 */

"use strict";

const crypto = require("crypto");
const path = require("path");
const express = require("express");

// Test API keys for this local node only (not real keys).
const HARNESS_KEY = "tipk_" + "harness0".repeat(4);
const HARNESS_TINY_KEY = "tipk_" + "tinylimit".repeat(4);

const ROOT = path.resolve(__dirname, "..", "..");
const SHARED = path.join(ROOT, "shared");
const SRC = path.join(ROOT, "node", "src");

const { initCrypto, shake256 } = require(path.join(SHARED, "crypto"));
const { nowMs } = require(path.join(SHARED, "time"));
const PC = require(path.join(SHARED, "protocol-constants"));
const { getGenesisPayload } = require(path.join(SRC, "genesis"));
const { loadConfig } = require(path.join(SRC, "config"));
const { initDAG } = require(path.join(SRC, "dag"));
const { initScoring } = require(path.join(SRC, "scoring"));
const { createCommitHandler } = require(path.join(SRC, "consensus", "commit-handler"));
const { createApp } = require(path.join(SRC, "api"));
const keyRotatedSchema = require(path.join(SRC, "schemas", "key-rotated"));
const { REVOKE_CONTRACT } = require(path.join(SRC, "schemas", "_registry"));
const { signPayload } = require(path.join(SRC, "schemas", "_common"));
const contentRegisterSchema = require(path.join(SRC, "schemas", "content-register"));
const { tipNormalize } = require(path.join(SHARED, "crypto"));

const NODE_ID = "tip://node/n_local_adoption";
const VP_ID = "tip://vp/v_local_adoption";
const T0 = 1767225600000; // 2026-01-01 00:00 UTC

async function main() {
  await initCrypto();
  const { ml_dsa65 } = await import("@noble/post-quantum/ml-dsa.js");
  // FIPS 204 key generation from a 32-byte seed: the same seed gives the same
  // key in Python's cryptography (MLDSA65PrivateKey.from_seed_bytes).
  const fromSeed = (seedHex) => {
    const { publicKey, secretKey } = ml_dsa65.keygen(Buffer.from(seedHex, "hex"));
    return { publicKey: Buffer.from(publicKey).toString("hex"), privateKey: Buffer.from(secretKey).toString("hex") };
  };

  try { PC._resetForTesting(); } catch { /* not initialized yet */ }
  PC.init(getGenesisPayload().protocol_constants);

  const dag = initDAG({ dbPath: ":memory:" });
  const nodeKp = fromSeed(shake256("local adoption node").slice(0, 64));
  const vpKp = fromSeed(shake256("local adoption vp").slice(0, 64));
  dag.saveNode({ node_id: NODE_ID, name: "local", public_key: nodeKp.publicKey, status: "active", registered_at: T0 });
  dag.saveVP({
    vp_id: VP_ID, name: "Local VP", jurisdiction: "US", jurisdiction_tier: "green",
    public_key: vpKp.publicKey, status: "active", registered_at: T0,
  });

  // API keys (node 2.9.15): the node checks a key's SHA-256 with the
  // operator's billing service. Here a stand-in for that service knows two
  // test keys: one with a normal per-minute limit, one whose limit is 2, so a
  // test can see the node's own rate-limit answer. Any other well-formed key
  // is answered invalid.
  const keyLimits = new Map([
    [crypto.createHash("sha256").update(HARNESS_KEY).digest("hex"), { key_id: "harness", rate_limit_per_min: 100000 }],
    [crypto.createHash("sha256").update(HARNESS_TINY_KEY).digest("hex"), { key_id: "harness_tiny", rate_limit_per_min: 2 }],
  ]);
  const billing = async (_url, init) => {
    const known = keyLimits.get(JSON.parse(init.body).key_hash);
    const body = JSON.stringify(known ? { valid: true, org_tip_id: null, ...known } : { valid: false });
    return { ok: true, status: 200, text: async () => body };
  };

  const config = {
    ...loadConfig(),
    nodeId: NODE_ID, nodeRegisteredId: NODE_ID, nodePrivateKey: nodeKp.privateKey,
    rateLimitMax: 100000,
    apiKeys: { url: "http://billing.harness.invalid", key: "harness", fetch: billing, log: { warn() {} } },
  };
  const scoring = initScoring(dag, config);

  // Consensus stand-in: accept into a queue; /_harness/commit orders it.
  const queued = [];
  const consensus = { current: { addTx: (tx) => { queued.push(tx); dag.saveMempoolTx(tx); return { added: true }; } } };
  const commitHandler = createCommitHandler({ dag, scoring, config, nodeId: NODE_ID });
  let round = 0;

  const app = createApp({ dag, scoring, config, consensus });
  const harness = express.Router();
  harness.use(express.json());

  harness.post("/identity", (req, res) => {
    const { tip_id, seed_hex } = req.body;
    const kp = fromSeed(seed_hex);
    const { seedAnchorTx } = require(path.join(ROOT, "node", "tests", "helpers", "seed-anchor-tx"));
    dag.saveIdentity({
      tip_id, region: "US", public_key: kp.publicKey, root_public_key: kp.publicKey,
      vp_id: VP_ID, verification_tier: "T1", tip_id_type: "personal", founding: false, status: "active",
      reviewer_consent: false, juror_consent: false, expert_consent: false,
      registered_at: T0, tx_id: seedAnchorTx(dag, "REGISTER_IDENTITY", { tip_id }, T0),
    });
    dag.setScore(tip_id, 700, 0, T0);
    res.json({ tip_id, public_key: kp.publicKey });
  });

  harness.post("/sign-rotation", (req, res) => {
    const { tip_id, old_seed_hex, new_seed_hex, effective_at } = req.body;
    const oldKp = fromSeed(old_seed_hex);
    const newKp = fromSeed(new_seed_hex);
    const fields = {
      tip_id, algorithm: "ml-dsa-65", new_public_key: newKp.publicKey,
      old_key_fingerprint: shake256(oldKp.publicKey).slice(0, 32), effective_at,
    };
    const signature = keyRotatedSchema.sign(keyRotatedSchema.buildSigningPayload(fields), oldKp.privateKey);
    res.json({ ...fields, signature });
  });

  harness.post("/sign-revocation", (req, res) => {
    const data = { tx_type: "REVOKE_VOLUNTARY", tip_id: req.body.tip_id, issuing_vp_id: VP_ID, reason_code: "user_request" };
    res.json({ ...data, signature: signPayload(REVOKE_CONTRACT.buildSigningPayload(data), vpKp.privateKey) });
  });

  // The signer's TIP client: sign a REGISTER_CONTENT body with the node's
  // own CNA-2.2 schema (as the node's tests do). The body is then sent to
  // the public POST /v1/content/register, the path a real client uses.
  harness.post("/sign-content", (req, res) => {
    const { tip_id, seed_hex, content, origin_code } = req.body;
    const fields = {
      origin_code, registered_urls: [], extras: {},
      authors: [{ key_mode: "attribution", role: "byline", signed: false, tip_id, tip_id_type: "personal" }],
      signer_tip_id: tip_id, attribution_mode: "self",
    };
    const payload = contentRegisterSchema.buildSigningPayload(fields, shake256(tipNormalize(content)));
    const signature = contentRegisterSchema.sign(payload, fromSeed(seed_hex).privateKey);
    res.json({ ...fields, cna_version: contentRegisterSchema.CURRENT_CNA_VERSION, content, content_type: "text", signature });
  });

  // A committed domain binding, as BIND_DOMAIN with its DNS or well-known
  // proof would leave it (the node's own tests seed bindings the same way).
  harness.post("/bind-domain", (req, res) => {
    const { domain, tip_id } = req.body;
    const at = nowMs();
    dag.saveDomainBinding({ domain, tip_id, binding_state: "verified", method: "dns", claimed_at: at,
      verified_at: at, expires_at: at + 30 * 24 * 3600 * 1000, consecutive_failures: 0, node_id: NODE_ID,
      claim_signature: null, binding_signature: null, tx_id: null });
    res.json({ domain, tip_id });
  });

  // A hostile or faulty node for the item 6 tests: it lists a revocation
  // with no signed transaction behind it, or reports a TIP-ID as inactive.
  // Only this node is changed; the other nodes keep the true state.
  harness.post("/fake-revocation", (req, res) => {
    const at = nowMs();
    dag.addRevocation(req.body.tip_id, "REVOKE_VOLUNTARY", at, req.body.tx_id || null);
    res.json({ tip_id: req.body.tip_id, timestamp: at });
  });

  harness.post("/set-status", (req, res) => {
    const rec = dag.getIdentity(req.body.tip_id);
    dag.saveIdentity({ ...rec, status: req.body.status });
    res.json({ tip_id: req.body.tip_id, status: req.body.status });
  });

  // The Verification Provider's status, as a governance decision would set it.
  harness.post("/set-vp-status", (req, res) => {
    const vp = dag.getVP(req.body.vp_id || VP_ID);
    dag.saveVP({ ...vp, status: req.body.status });
    res.json({ vp_id: vp.vp_id, status: req.body.status });
  });

  harness.post("/commit", (req, res) => {
    round += 1;
    const txs = queued.splice(0);
    commitHandler.commitOrderedTxs(txs, round, { certTimestamp: nowMs() });
    res.json({ round, committed: txs.map((t) => t.tx_type) });
  });

  const outer = express();
  outer.use("/_harness", harness);
  outer.use(app);

  const port = Number(process.argv[2] || 0);
  const server = outer.listen(port, "127.0.0.1", () => {
    process.stdout.write(`READY ${server.address().port}\n`);
  });
}

main().catch((err) => { process.stderr.write(`${err && err.stack ? err.stack : err}\n`); process.exit(1); });
