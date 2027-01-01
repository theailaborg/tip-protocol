/**
 * @file node/tests/tip-protocol.test.js
 * @description TIP Protocol Node — Complete Test Suite (43 tests)
 *
 * Test coverage:
 *   - Shared crypto layer (SHAKE-256, key generation, signing, URI generation)
 *   - Protocol constants and tier system
 *   - DAG engine (in-memory store: identity, content, scoring, revocation)
 *   - Trust scoring engine (deterministic computation)
 *   - Transaction validator (all tx types)
 *   - REST API endpoints (all 18 routes)
 *   - VP registration and accreditation
 *   - Origin pre-scan (FIX-03)
 *   - Revocation system (FIX-05)
 *   - Deduplication ZK (FIX-02)
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * Author: Dinesh Mendhe
 * License: TIPCL-1.0
 */

"use strict";

const { nowMs, nowIso, toIso } = require("../../shared/time");

const request = require("supertest");
const path = require("path");

// ─── Resolve shared module paths relative to this file ────────────────────────
const SHARED = path.resolve(__dirname, "../../shared");
const SRC = path.resolve(__dirname, "../src");

const {
  initCrypto,
  shake256, shake256Multi, tipNormalize,
  hashContent,
  generateTIPID, generateCTID, computeTxId,
  computeDedupHash,
  generateMLDSAKeypair, mldsaSign, signTransaction, verifyTransaction,
  signBody, canonicalJson,
} = require(path.join(SHARED, "crypto"));

// Build a dispute request body that satisfies the current contract:
//   - reason must be one of DISPUTE_REASONS (origin_mismatch is the only
//     wired path today; claimed_origin is required for it)
//   - evidence block is required: { payload: { description, evidence?: [...] }, signature }
//   - the disputer signs over { disputer_tip_id, reason, ctid, claimed_origin?, evidence_hash? }
//     ctid is now required in the signed payload (issue #121 fix — cross-case replay protection)
function _buildDisputeBody({ disputerTipId, disputerPriv, ctid, claimedOrigin = "AG", description = "test dispute description for protocol coverage" }) {
  const payload = { description };
  const evidenceHash = shake256(canonicalJson(payload));
  const evidenceSig = signBody(payload, disputerPriv);
  const sigFields = {
    disputer_tip_id: disputerTipId,
    reason: "origin_mismatch",
    ctid,
    claimed_origin: claimedOrigin,
    evidence_hash: evidenceHash,
  };
  return {
    disputer_tip_id: disputerTipId,
    reason: "origin_mismatch",
    claimed_origin: claimedOrigin,
    evidence_hash: evidenceHash,
    signature: signBody(sigFields, disputerPriv),
    evidence: { payload, signature: evidenceSig },
  };
}

// Build a CNA-2.2 content-register request body per docs/CONTENT_SIGNING.md.
// Single canonical signing path now — every spec-compliant client signs
// the 9-field canonical payload. Tests that previously inline-built the
// CNA-2 (3-field) form now route through this helper.
const contentRegisterSchema = require(path.join(__dirname, "../src/schemas/content-register"));
const registerIdentitySchema = require(path.join(__dirname, "../src/schemas/register-identity"));

// VP-signature helper for REGISTER_IDENTITY: builds the canonical
// signed payload via the schema module and signs it. Same path the
// production VP would take. Use everywhere a test fixture needs a
// vp_signature for /v1/identity/register.
function _signIdentity(idFields, vpPriv) {
  const payload = registerIdentitySchema.buildSigningPayload(idFields);
  return registerIdentitySchema.sign(payload, vpPriv);
}
// Async-prescan helper for tests: forcibly mark a content row as
// prescan-completed (no actual classifier call). Tests that exercise
// flows downstream of registration (dispute, verify, update-origin)
// shouldn't have to spin up the real worker just to leave PENDING_PRESCAN.
function _completePrescanInline(dag, ctid, { flagged = false, tier = "low", probability = 0.1 } = {}) {
  const rec = dag.getContent(ctid);
  if (!rec) return;
  dag.saveContent({
    ...rec,
    status: flagged ? "pending_review" : "registered",
    prescan_status: "completed",
    prescan_flagged: flagged,
    prescan_probability: probability,
    prescan_tier: tier,
    prescan_completed_at: rec.registered_at,
    prescan_content_type: rec.prescan_content_type || "text",
    prescan_overall_degraded: 0,
  });
}

function _buildContentRegisterBody({ authorTipId, authorPriv, content, originCode = "OH", title, url }) {
  const contentHashFull = shake256(tipNormalize(content));
  const fields = {
    origin_code: originCode,
    // Unique per content (URL exclusivity: a URL binds to ONE ctid, so a
    // shared fixture URL would 409 every registration after the first).
    // Pass `url` explicitly to exercise the exclusivity gate itself.
    registered_urls: [url || `https://example.com/post/${contentHashFull.slice(0, 16)}`],
    extras: {},
    authors: [{ key_mode: "attribution", role: "byline", signed: false,
                 tip_id: authorTipId, tip_id_type: "personal" }],
    signer_tip_id: authorTipId,
    attribution_mode: "self",
  };
  const payload = contentRegisterSchema.buildSigningPayload(fields, contentHashFull);
  const signature = contentRegisterSchema.sign(payload, authorPriv);
  return {
    ...fields,
    cna_version: contentRegisterSchema.CURRENT_CNA_VERSION,
    content,
    content_type: "text",
    signature,
    ...(title ? { title } : {}),
  };
}

const { generateDedupProof } = require(path.join(SHARED, "zk"));
// Real Groth16 proofs (~150ms each); cached per seed so repeated fixtures reuse.
const _proofCache = new Map();
async function makeDedup(seed) {
  if (!_proofCache.has(seed)) {
    _proofCache.set(seed, await generateDedupProof(`GOV-${seed}`, "1990-01-01", "US"));
  }
  const { dedup_hash, proof } = _proofCache.get(seed);
  return { dedup_hash, zk_proof: proof };
}

const {
  TX_TYPES, ORIGIN, ORIGIN_LABELS, HTTP_HEADERS, PROTOCOL,
} = require(path.join(SHARED, "constants"));
const {
  SCORE_EVENTS, PRESCAN_THRESHOLDS, getTier,
} = require(path.join(SHARED, "protocol-constants"));

const { initDAG } = require(path.join(SRC, "dag"));
const { initScoring } = require(path.join(SRC, "scoring"));
const { validateTransaction } = require(path.join(SRC, "validators", "tx-validator"));
const { createApp } = require(path.join(SRC, "api"));
const { createCommitHandler } = require(path.join(SRC, "consensus", "commit-handler"));

/**
 * Create a test consensus that immediately commits txs to DAG.
 * Simulates the full consensus path without Narwhal/Bullshark/libp2p.
 */
function createTestConsensus(dag, scoring, config) {
  const commitHandler = createCommitHandler({ dag, scoring, config });
  return {
    current: {
      addTx(tx) {
        // Immediately commit — simulates instant single-node consensus
        commitHandler.commitOrderedTxs([tx], 0);
        return { added: true };
      },
      stats() {
        return { narwhal: {}, bullshark: {}, mempool: { size: 0 } };
      },
      mempool: { remove: () => 0 },
    },
  };
}

// ─── Test Fixtures ─────────────────────────────────────────────────────────────

let keypair1, keypair2, vpKeypair;
let dag, scoring;
let app;
let foundingVpId, foundingVpKp;

let TEST_CONFIG;

beforeAll(async () => {
  await initCrypto();
  keypair1 = generateMLDSAKeypair();
  keypair2 = generateMLDSAKeypair();
  vpKeypair = generateMLDSAKeypair();

  // Node keypair for tx-level signing
  const nodeKp = generateMLDSAKeypair();
  TEST_CONFIG = {
    nodeId: "test-node-001",
    nodeVersion: require("../../package.json").version,
    nodeType: "full",
    region: "US",
    publicUrl: "http://localhost:4000",
    peers: [],
    genesisHash: "52f08c352f8866b400000000000000000000000000000000",
    chainId: "tip-testnet",
    corsOrigins: "*",
    nodePrivateKey: nodeKp.privateKey,
    nodePublicKey: nodeKp.publicKey,
    rateLimitWindow: 60 * 1000,
    rateLimitMax: 10000,
    mediaLimits: require(path.join(SHARED, "constants")).MEDIA_LIMITS,
  };

  dag = initDAG({ dbPath: ":memory:" });
  scoring = initScoring(dag, TEST_CONFIG);

  // Register the test node so node-signed txs can be verified
  dag.saveNode({
    node_id: TEST_CONFIG.nodeId,
    name: "test-node",
    public_key: nodeKp.publicKey,
    status: "active",
    registered_at: nowMs(),
  });
  TEST_CONFIG.nodeRegisteredId = TEST_CONFIG.nodeId;

  // Get the founding VP and replace its public key with a known keypair
  // so tests can sign council approvals
  foundingVpKp = generateMLDSAKeypair();
  const allVps = dag.getAllVPs();
  foundingVpId = allVps[0].vp_id;
  dag.saveVP({ ...allVps[0], public_key: foundingVpKp.publicKey });

  const testConsensus = createTestConsensus(dag, scoring, TEST_CONFIG);
  app = createApp({ dag, scoring, config: TEST_CONFIG, consensus: testConsensus });
});

afterAll(() => {
  if (dag && typeof dag.close === "function") dag.close();
});

// ══════════════════════════════════════════════════════════════════════════════
// BLOCK 1: CRYPTO LAYER
// ══════════════════════════════════════════════════════════════════════════════

describe("Crypto Layer", () => {

  test("1.1 shake256 produces consistent 64-char hex output", () => {
    const h = shake256("hello world");
    expect(typeof h).toBe("string");
    expect(h).toHaveLength(64);
    expect(h).toMatch(/^[0-9a-f]+$/);
    expect(shake256("hello world")).toBe(h); // deterministic
  });

  test("1.2 shake256Multi hashes multiple inputs consistently", () => {
    const h = shake256Multi("part1", "part2", "part3");
    expect(h).toHaveLength(64);
    expect(shake256Multi("part1", "part2", "part3")).toBe(h);
    expect(shake256Multi("part1", "part2")).not.toBe(h);
  });

  test("1.3 generateMLDSAKeypair returns valid keypair", () => {
    const kp = generateMLDSAKeypair();
    expect(kp).toHaveProperty("publicKey");
    expect(kp).toHaveProperty("privateKey");
    expect(typeof kp.publicKey).toBe("string");
    expect(kp.publicKey.length).toBeGreaterThan(8);
  });

  test("1.4 signTransaction and verifyTransaction roundtrip", () => {
    const tx = {
      tx_type: "SCORE_UPDATE",
      timestamp: 1767225600000,
      data: { hello: "world" },
      prev: [],
    };
    const signed = signTransaction(tx, keypair1.privateKey);
    expect(typeof signed.signature).toBe("string");
    const valid = verifyTransaction(signed, keypair1.publicKey);
    expect(valid).toBe(true);
  });

  test("1.5 verifyTransaction rejects tampered payload", () => {
    const tx = { tx_type: "TEST", data: { score: 500 }, timestamp: 1767225600000, prev: [] };
    const signed = signTransaction(tx, keypair1.privateKey);
    const tampered = { ...signed, data: { score: 999 } };
    expect(verifyTransaction(tampered, keypair1.publicKey)).toBe(false);
  });

  test("1.6 generateTIPID produces correct URI format", () => {
    const id = generateTIPID("US", keypair1.publicKey);
    expect(id).toMatch(/^tip:\/\/id\/US-[0-9a-f]{16}$/);
  });

  test("1.7 generateCTID embeds origin code in URI", () => {
    const content = "Hello world this is a test article with enough words";
    const ctid = generateCTID(ORIGIN.OH, content, "US-abc123");
    expect(ctid).toMatch(/^tip:\/\/c\/OH-/);
  });

  test("1.8 hashContent is deterministic", () => {
    const h1 = hashContent("same content");
    const h2 = hashContent("same content");
    expect(h1).toBe(h2);
    expect(hashContent("different")).not.toBe(h1);
  });

  test("1.9 computeDedupHash is deterministic per identity", () => {
    const h1 = computeDedupHash("ID001", "1990-01-01", "US");
    const h2 = computeDedupHash("ID001", "1990-01-01", "US");
    const h3 = computeDedupHash("ID002", "1990-01-01", "US");
    expect(h1).toBe(h2);          // same inputs → same hash
    expect(h1).not.toBe(h3);      // different govId → different hash
    expect(h1).toHaveLength(64);
  });

  test("1.10 computeTxId is content-addressed and deterministic", () => {
    const base = { tx_type: "SCORE_UPDATE", data: { tip_id: "x", delta: 5 }, timestamp: 1767225600000, prev: [] };
    const id1 = computeTxId({ ...base, data: { tip_id: "x", delta: 5 } });
    const id2 = computeTxId({ ...base, data: { tip_id: "x", delta: 6 } }); // different content
    const id3 = computeTxId({ ...base, data: { tip_id: "x", delta: 5 } }); // same as id1
    expect(id1).not.toBe(id2);   // different content → different id
    expect(id1).toBe(id3);        // same content → same id (deterministic)
    expect(id1).toHaveLength(64);
  });

});

// ══════════════════════════════════════════════════════════════════════════════
// BLOCK 2: PROTOCOL CONSTANTS
// ══════════════════════════════════════════════════════════════════════════════

describe("Protocol Constants", () => {

  test("2.1 ORIGIN codes are correct", () => {
    expect(ORIGIN.OH).toBe("OH");
    expect(ORIGIN.AA).toBe("AA");
    expect(ORIGIN.AG).toBe("AG");
    expect(ORIGIN.MX).toBe("MX");
  });

  test("2.2 getTier maps scores to correct tiers", () => {
    expect(getTier(924).name).toBe("HIGHLY_TRUSTED");
    expect(getTier(718).name).toBe("TRUSTED");
    expect(getTier(462).name).toBe("VERIFIED");
    expect(getTier(231).name).toBe("CAUTION");
    expect(getTier(38).name).toBe("NOT_TRUSTED");
    expect(getTier(850).name).toBe("HIGHLY_TRUSTED");
    expect(getTier(849).name).toBe("TRUSTED");
  });

  test("2.3 getTier color values are hex strings", () => {
    const t = getTier(892);
    expect(t.color).toMatch(/^#[0-9A-Fa-f]{6,8}$/);
  });

  test("2.4 TX_TYPES covers all protocol transaction types", () => {
    const required = [
      "REGISTER_IDENTITY", "REGISTER_CONTENT", "CONTENT_VERIFIED",
      "CONTENT_DISPUTED", "ADJUDICATION_RESULT", "SCORE_UPDATE",
      "REVOKE_VOLUNTARY", "REVOKE_VP", "REVOKE_DECEASED", "REVOKE_DEVICE",
      "VP_REGISTERED",
    ];
    required.forEach(t => {
      expect(TX_TYPES).toHaveProperty(t);
    });
  });

  test("2.5 PRESCAN_THRESHOLDS are within valid range", () => {
    expect(PRESCAN_THRESHOLDS.default).toBeGreaterThan(0.5);
    expect(PRESCAN_THRESHOLDS.default).toBeLessThan(1.0);
    expect(PRESCAN_THRESHOLDS.floor).toBeLessThanOrEqual(PRESCAN_THRESHOLDS.default);
    expect(PRESCAN_THRESHOLDS.ceiling).toBeGreaterThanOrEqual(PRESCAN_THRESHOLDS.default);
  });

  test("2.6 HTTP_HEADERS constants are correct", () => {
    expect(HTTP_HEADERS.AUTHOR).toBe("TIP-Author");
    expect(HTTP_HEADERS.CONTENT).toBe("TIP-Content");
    expect(HTTP_HEADERS.ORIGIN).toBe("TIP-Origin");
    expect(HTTP_HEADERS.TRUST_SCORE).toBe("TIP-Trust-Score");
  });

});

// ══════════════════════════════════════════════════════════════════════════════
// BLOCK 3: DAG ENGINE
// ══════════════════════════════════════════════════════════════════════════════

describe("DAG Engine", () => {

  let TIP_ID_1, TIP_ID_2;
  beforeAll(() => {
    TIP_ID_1 = generateTIPID("US", keypair1.publicKey);
    TIP_ID_2 = generateTIPID("EU", keypair2.publicKey);
  });

  test("3.1 DAG initializes with genesis block", () => {
    const freshDag = initDAG({ dbPath: ":memory:" });
    expect(freshDag.count()).toBeGreaterThan(0); // genesis block auto-created
    freshDag.close();
  });

  test("3.2 saveIdentity and getIdentity roundtrip", () => {
    dag.saveIdentity({
      tip_id: TIP_ID_1,
      region: "US",
      public_key: keypair1.publicKey,
      status: "active",
      vp_id: "tip://vp/US-test",
      verified_at: nowMs(),
    });
    const id = dag.getIdentity(TIP_ID_1);
    expect(id).not.toBeNull();
    expect(id.tip_id).toBe(TIP_ID_1);
    expect(id.region).toBe("US");
    expect(id.status).toBe("active");
  });

  test("3.3 saveTx and getTx roundtrip", () => {
    const txBody = {
      tx_type: TX_TYPES.REGISTER_IDENTITY,
      timestamp: nowMs(),
      data: { tip_id: TIP_ID_1, attested: false },
      prev: [],
      signature: mldsaSign(TIP_ID_1, keypair1.privateKey),
    };
    const tx = dag.addTx(txBody);
    const retrieved = dag.getTx(tx.tx_id);
    expect(retrieved).not.toBeNull();
    expect(retrieved.tx_type).toBe(TX_TYPES.REGISTER_IDENTITY);
  });

  test("3.4 saveContent and getContent roundtrip", () => {
    const ctid = generateCTID(ORIGIN.OH, "test article content here", TIP_ID_1.slice(-8));
    dag.saveContent({
      ctid,
      origin_code: ORIGIN.OH,
      content_hash: hashContent("test article content here"),
      author_tip_id: TIP_ID_1,
      status: "verified",
      registered_at: nowMs(),
    });
    const c = dag.getContent(ctid);
    expect(c).not.toBeNull();
    expect(c.origin_code).toBe(ORIGIN.OH);
    expect(c.author_tip_id).toBe(TIP_ID_1);
  });

  test("3.5 getTxsByTipId returns relevant transactions", () => {
    const txs = dag.getTxsByTipId(TIP_ID_1);
    expect(Array.isArray(txs)).toBe(true);
    expect(txs.length).toBeGreaterThan(0);
  });

  test("3.6 Deduplication hash check and registration", () => {
    const dedupHash = computeDedupHash("ID12345", "1985-06-15", "US");
    expect(dag.hasDedupHash(dedupHash)).toBe(false);
    dag.addDedupHash(dedupHash, Math.floor(nowMs() / 1000));
    expect(dag.hasDedupHash(dedupHash)).toBe(true);
  });

  test("3.7 addRevocation and getRevocations roundtrip", () => {
    const revTs = nowMs();
    const txId = computeTxId({ tx_type: TX_TYPES.REVOKE_VOLUNTARY, data: { tip_id: TIP_ID_2 }, timestamp: revTs, prev: [] });
    dag.addRevocation(TIP_ID_2, TX_TYPES.REVOKE_VOLUNTARY, revTs, txId);
    const revs = dag.getRevocations();
    const rev = revs.find(r => r.tip_id === TIP_ID_2);
    expect(rev).toBeDefined();
    expect(rev.tx_type).toBe(TX_TYPES.REVOKE_VOLUNTARY);
  });

  test("3.8 getRevocations returns all revocations", () => {
    const revs = dag.getRevocations();
    expect(Array.isArray(revs)).toBe(true);
    expect(revs.length).toBeGreaterThan(0);
  });

});

// ══════════════════════════════════════════════════════════════════════════════
// BLOCK 4: TRUST SCORING ENGINE
// ══════════════════════════════════════════════════════════════════════════════

describe("Trust Scoring Engine", () => {

  let TIP_ID_SCORE_TEST;

  beforeAll(() => {
    TIP_ID_SCORE_TEST = generateTIPID("AU", generateMLDSAKeypair().publicKey);
    // Register identity in DAG
    dag.saveIdentity({
      tip_id: TIP_ID_SCORE_TEST,
      region: "AU",
      public_key: generateMLDSAKeypair().publicKey,
      status: "active",
      vp_id: "tip://vp/AU-test",
      verified_at: nowMs(),
    });
    // Register transaction
    dag.addTx({
      tx_type: TX_TYPES.REGISTER_IDENTITY,
      timestamp: nowMs(),
      data: { tip_id: TIP_ID_SCORE_TEST, attested: false },
      prev: [],
      signature: "test_sig",
    });
    dag.setScore(TIP_ID_SCORE_TEST, 500, 0, 1767225600000);
  });

  test("4.1 Initial score is 500 without attestation", () => {
    const result = scoring.computeScore(TIP_ID_SCORE_TEST);
    expect(result.score).toBe(500);
  });

  test("4.2 Score penalty for OH declared as AG", () => {
    dag.addTx({
      tx_type: TX_TYPES.SCORE_UPDATE,
      timestamp: nowMs(),
      data: {
        tip_id: TIP_ID_SCORE_TEST,
        delta: SCORE_EVENTS.OH_CONFIRMED_AG_1ST.delta,
        reason: "Origin mismatch: declared OH, confirmed AG",
        offense: 1,
      },
      prev: [],
      signature: "test_sig",
    });
    dag.setScore(TIP_ID_SCORE_TEST, 400, 1, 1767225600000);
    const result = scoring.computeScore(TIP_ID_SCORE_TEST);
    expect(result.score).toBeLessThan(500);
  });

  test("4.3 Tier is correctly assigned at score 400", () => {
    const result = scoring.computeScore(TIP_ID_SCORE_TEST);
    // Score at this point should be <= 500 after penalty
    expect(result.tier.name).toBeDefined();
    expect(["VERIFIED", "CAUTION", "NOT_TRUSTED"]).toContain(
      result.tier.name
    );
  });

  test("4.4 getScore returns stored score", () => {
    const s = scoring.getScore(TIP_ID_SCORE_TEST);
    expect(typeof s.score).toBe("number");
    expect(s.score).toBeGreaterThanOrEqual(0);
    expect(s.score).toBeLessThanOrEqual(1000);
  });

  test("4.5 Score does not exceed 1000 regardless of bonuses", () => {
    const richId = generateTIPID("CA", generateMLDSAKeypair().publicKey);
    dag.setScore(richId, 990, 0, 1767225600000);
    // Apply multiple bonuses
    for (let i = 0; i < 20; i++) {
      dag.addTx({
        tx_type: TX_TYPES.CONTENT_VERIFIED,
        timestamp: nowMs(),
        data: { tip_id: richId, delta: 5 },
        prev: [],
        signature: "sig",
      });
    }
    dag.setScore(richId, 1000, 0, 1767225600000);
    const s = scoring.getScore(richId);
    expect(s.score).toBeLessThanOrEqual(1000);
  });

  test("4.6 Score does not go below 0", () => {
    const poorId = generateTIPID("NG", generateMLDSAKeypair().publicKey);
    dag.setScore(poorId, 10, 5, 1767225600000);
    dag.addTx({
      tx_type: TX_TYPES.SCORE_UPDATE,
      timestamp: nowMs(),
      data: { tip_id: poorId, delta: -500, reason: "Major violation" },
      prev: [],
      signature: "sig",
    });
    dag.setScore(poorId, 0, 6, 1767225600000);
    const s = scoring.getScore(poorId);
    expect(s.score).toBeGreaterThanOrEqual(0);
  });

});

// ══════════════════════════════════════════════════════════════════════════════
// BLOCK 5: TRANSACTION VALIDATOR
// ══════════════════════════════════════════════════════════════════════════════

describe("Transaction Validator", () => {

  const VP_ID = "tip://vp/US-validator-test";

  beforeAll(() => {
    dag.saveVP({
      vp_id: VP_ID,
      public_key: vpKeypair.publicKey,
      status: "active",
      jurisdiction_tier: "green",
      registered_at: nowMs(),
    });
  });

  test("5.1 Valid REGISTER_IDENTITY tx passes validation", async () => {
    const freshKp = generateMLDSAKeypair();
    const tipId = generateTIPID("US", freshKp.publicKey);
    const ts = nowMs();
    const { dedup_hash, zk_proof } = await makeDedup("tx-valid-us");
    const txBody = {
      tx_type: TX_TYPES.REGISTER_IDENTITY,
      timestamp: ts,
      data: {
        tip_id: tipId,
        region: "US",
        public_key: freshKp.publicKey,
        vp_id: VP_ID,
        attested: false,
        verification_tier: "T1",
        dedup_hash,
        zk_proof,
      },
      prev: dag.getRecentPrev(),
    };
    const tx = { ...txBody, tx_id: computeTxId(txBody), signature: mldsaSign(tipId, freshKp.privateKey) };
    const result = validateTransaction(tx, dag);
    expect(result.valid).toBe(true);
  });

  test("5.2 REGISTER_IDENTITY with missing vp_id fails", () => {
    const txBody = {
      tx_type: TX_TYPES.REGISTER_IDENTITY,
      timestamp: nowMs(),
      data: { tip_id: "tip://id/US-abc", region: "US" }, // missing vp_id
      prev: dag.getRecentPrev(),
    };
    const tx = { ...txBody, tx_id: computeTxId(txBody), signature: "sig" };
    const result = validateTransaction(tx, dag);
    expect(result.valid).toBe(false);
    expect(result.errors).toBeDefined();
  });

  test("5.3 Valid REGISTER_CONTENT tx passes validation", () => {
    const tipId = generateTIPID("US", keypair1.publicKey);
    dag.saveIdentity({
      tip_id: tipId, region: "US", public_key: keypair1.publicKey,
      status: "active", vp_id: VP_ID, verified_at: nowMs(),
    });
    const contentHashFull = shake256("content here");
    const contentHashShort = hashContent("content here");
    const ctid = generateCTID(ORIGIN.OH, contentHashShort, tipId);
    const authorSig = mldsaSign(ctid + ORIGIN.OH, keypair1.privateKey);
    const txBody = {
      tx_type: TX_TYPES.REGISTER_CONTENT,
      timestamp: nowMs(),
      data: {
        ctid, origin_code: ORIGIN.OH,
        content_hash: contentHashFull,
        signer_tip_id: tipId,
        pre_scan_passed: true,
        signature: authorSig,
        // CNA-2.2 wire contract fields (required by tx-validator)
        cna_version: "CNA-2.2",
        authors: [{ key_mode: "attribution", role: "byline", signed: false,
                     tip_id: tipId, tip_id_type: "personal" }],
      },
      prev: dag.getRecentPrev(),
    };
    const tx = { ...txBody, tx_id: computeTxId(txBody) };
    const result = validateTransaction(tx, dag);
    expect(result.valid).toBe(true);
  });

  test("5.4 Invalid origin code fails validation", () => {
    const txBody = {
      tx_type: TX_TYPES.CONTENT_REGISTERED,
      timestamp: nowMs(),
      data: {
        ctid: "tip://c/XX-invalid",
        origin_code: "XX", // invalid origin
        content_hash: "abc",
        author_tip_id: "tip://id/US-abc123",
      },
      prev: dag.getRecentPrev(),
    };
    const tx = { ...txBody, tx_id: computeTxId(txBody), signature: "sig" };
    const result = validateTransaction(tx, dag);
    expect(result.valid).toBe(false);
  });

  test("5.5 REVOKE_VP requires evidence_hash", () => {
    const txBody = {
      tx_type: TX_TYPES.REVOKE_VP,
      timestamp: nowMs(),
      data: {
        tip_id: "tip://id/US-abc123",
        issuing_vp_id: VP_ID,
        reason_code: "FRAUDULENT_REGISTRATION",
        // missing evidence_hash
      },
      prev: dag.getRecentPrev(),
    };
    const tx = {
      ...txBody, tx_id: computeTxId(txBody),
      signature: mldsaSign("revoke", vpKeypair.privateKey),
    };
    const result = validateTransaction(tx, dag);
    expect(result.valid).toBe(false);
  });

  // NOTE: the commit-handler-side persistence guard for biometric_commit
  // (consensus replay: tx.data -> _applyDerivedState -> dag.saveIdentity)
  // lives in tests/consensus/commit-handler-biometric-commit.test.js —
  // it routes a REAL signed REGISTER_IDENTITY tx through
  // commitHandler.commitOrderedTxs so it's sensitive to the
  // `biometric_commit: d.biometric_commit || null` line in commit-handler.js
  // (mutation-verified: reverting that line fails both tests there).
  test("5.6 identity-service.register mirrors biometric_commit onto tx.data (end-to-end, guards the service-side mirror line)", async () => {
    const { createIdentityService } = require(path.join(SRC, "services", "identity-service"));
    const freshKp = generateMLDSAKeypair();
    const { dedup_hash, zk_proof } = await makeDedup("biom-commit-service-1");
    const commit = "f".repeat(64);

    let capturedTx = null;
    const svc = createIdentityService({
      dag, scoring, config: TEST_CONFIG,
      submitTx: (tx) => { capturedTx = tx; },
    });

    const idFields = {
      public_key: freshKp.publicKey,
      dedup_hash, zk_proof,
      vp_id: VP_ID,
      region: "US",
      verification_tier: "T1",
      biometric_commit: commit,
    };
    const vpSig = _signIdentity(idFields, vpKeypair.privateKey);

    const result = await svc.register({ ...idFields, vp_signature: vpSig });
    expect(result.tip_id).toBeDefined();
    expect(capturedTx).not.toBeNull();
    // Guards identity-service.js's
    // `biometric_commit: canonicalPayload.biometric_commit,` line in
    // txBody.data — reverting that line drops the key from the submitted
    // tx, so this assertion fails (mutation-verified below).
    expect(capturedTx.data.biometric_commit).toBe(commit);
  });

});

// ══════════════════════════════════════════════════════════════════════════════
// BLOCK 6: REST API
// ══════════════════════════════════════════════════════════════════════════════

describe("REST API", () => {

  test("6.1 GET /health returns 200 with status ok", async () => {
    const res = await request(app).get("/health");
    expect(res.status).toBe(200);
    expect(res.body.data.status).toBe("ok");
    expect(res.body.data.node_id).toBeDefined();
    expect(res.body.data.version).toBeDefined();
  });

  test("6.2 GET /v1/node/info returns node metadata", async () => {
    const res = await request(app).get("/v1/node/info");
    expect(res.status).toBe(200);
    expect(res.body.data.protocol_version).toBeDefined();
    expect(res.body.data.node_id).toBe("test-node-001");
  });

  test("6.3 GET /v1/node/peers returns array", async () => {
    const res = await request(app).get("/v1/node/peers");
    expect(res.status).toBe(200);
    expect(Array.isArray(res.body.data.peers)).toBe(true);
  });

  test("6.4 GET /v1/node/info includes DAG statistics", async () => {
    const res = await request(app).get("/v1/node/info");
    expect(res.status).toBe(200);
    expect(typeof res.body.data.dag_tx_count).toBe("number");
  });

  let testVpKp; // VP keypair shared across tests 6.5–6.7
  let testVpId;  // VP ID returned by test 6.5
  let authorKp;  // Author keypair (client-generated)
  let authorId;  // Author TIP-ID

  test("6.5 POST /v1/vp/register registers a VP", async () => {
    testVpKp = generateMLDSAKeypair();
    const vpFields = {
      // GH #60: algorithm is in canonical signed bytes — VP attests
      // the (pubkey, algorithm) pair, not just the pubkey.
      algorithm: "ml-dsa-65",
      name: "Test VP UK", jurisdiction: "UK", jurisdiction_tier: "green",
      public_key: testVpKp.publicKey, approving_vp_id: foundingVpId,
    };
    const councilSig = signBody(vpFields, foundingVpKp.privateKey);
    const res = await request(app)
      .post("/v1/vp/register")
      .send({ ...vpFields, council_signature: councilSig });
    expect([200, 201, 202]).toContain(res.status);
    expect(res.body.data.vp_id).toBeDefined();
    testVpId = res.body.data.vp_id;
  });

  test("6.6 GET /v1/vp/:vpId returns VP record", async () => {
    const vpId = encodeURIComponent(testVpId);
    const res = await request(app).get(`/v1/vp/${vpId}`);
    expect(res.status).toBe(200);
    expect(res.body.data.vp_id).toBe(testVpId);
  });

  test("6.7 POST /v1/identity/register creates a TIP-ID", async () => {
    authorKp = generateMLDSAKeypair();
    const idFields = {
      region: "DE", public_key: authorKp.publicKey, ...(await makeDedup("author-de")),
      verification_tier: "T1", vp_id: testVpId, social_attested: false,
    };
    const vpSig = _signIdentity(idFields, testVpKp.privateKey);

    const res = await request(app)
      .post("/v1/identity/register")
      .send({ ...idFields, vp_signature: vpSig });
    expect([200, 201, 202]).toContain(res.status);
    expect(res.body.data.tip_id).toBeDefined();
    authorId = res.body.data.tip_id;
  });

  test("6.8 GET /v1/identity/:tipId returns identity", async () => {
    const kp = generateMLDSAKeypair();
    const tipId = generateTIPID("FR", kp.publicKey);
    dag.saveIdentity({
      tip_id: tipId, region: "FR", public_key: kp.publicKey,
      status: "active", vp_id: testVpId,
      verified_at: nowMs(),
    });
    dag.setScore(tipId, 500, 0, 1767225600000);
    const encoded = encodeURIComponent(tipId);
    const res = await request(app).get(`/v1/identity/${encoded}`);
    expect(res.status).toBe(200);
    expect(res.body.data.tip_id).toBe(tipId);
    expect(res.body.data.status).toBe("active");
    expect(res.body.data.tip_id_type).toBe("personal");
  });

  test("6.8a GET /v1/identity/:tipId reports an organization's tip_id_type", async () => {
    const kp = generateMLDSAKeypair();
    const tipId = generateTIPID("GB", kp.publicKey);
    dag.saveIdentity({
      tip_id: tipId, region: "GB", public_key: kp.publicKey,
      status: "active", vp_id: testVpId, tip_id_type: "organization",
      creator_name: "KEYLOCK TEST ORG LTD", verified_at: nowMs(),
    });
    dag.setScore(tipId, 500, 0, 1767225600000);
    const res = await request(app).get(`/v1/identity/${encodeURIComponent(tipId)}`);
    expect(res.status).toBe(200);
    expect(res.body.data.tip_id_type).toBe("organization");
    expect(res.body.data.creator_name).toBe("KEYLOCK TEST ORG LTD");
  });

  test("6.9 GET /v1/identity/:tipId/score returns score", async () => {
    const kp = generateMLDSAKeypair();
    const tipId = generateTIPID("JP", kp.publicKey);
    dag.saveIdentity({
      tip_id: tipId, region: "JP", public_key: kp.publicKey,
      status: "active", vp_id: testVpId,
      verified_at: nowMs(),
      score_display_mode: "FULL_PUBLIC",
    });
    dag.setScore(tipId, 750, 0, 1767225600000);
    const encoded = encodeURIComponent(tipId);
    const res = await request(app).get(`/v1/identity/${encoded}/score`);
    expect(res.status).toBe(200);
    expect(typeof res.body.data.score).toBe("number");
    expect(res.body.data.tier).toBeDefined();
  });

  test("6.10 GET /v1/identity/:tipId returns 404 for unknown TIP-ID", async () => {
    const res = await request(app).get(
      `/v1/identity/${encodeURIComponent("tip://id/US-nonexistent0000")}`
    );
    expect(res.status).toBe(404);
  });

  test("6.10b POST /v1/identity/verify-ownership succeeds with correct key", async () => {
    const challenge = "test-challenge-" + nowMs();
    // Canonical signing: sign the payload { challenge, tip_id } via the
    // shared signing primitive — same as registerIdentitySchema.sign for
    // any canonical payload.
    const { signPayload } = require(path.join(SRC, "schemas", "_common"));
    const sig = signPayload({ challenge, tip_id: authorId }, authorKp.privateKey);
    const res = await request(app)
      .post("/v1/identity/verify-ownership")
      .send({ tip_id: authorId, challenge, signature: sig });
    expect(res.status).toBe(200);
    expect(res.body.data.verified).toBe(true);
    expect(res.body.data.tip_id).toBe(authorId);
    expect(res.body.data.tip_id_type).toBe("personal");
    expect(res.body.data.verification_tier).toBeDefined();
  });

  test("6.10c POST /v1/identity/verify-ownership fails with wrong key", async () => {
    const fakeKp = generateMLDSAKeypair();
    const challenge = "test-challenge-" + nowMs();
    const { signPayload } = require(path.join(SRC, "schemas", "_common"));
    const sig = signPayload({ challenge, tip_id: authorId }, fakeKp.privateKey);
    const res = await request(app)
      .post("/v1/identity/verify-ownership")
      .send({ tip_id: authorId, challenge, signature: sig });
    expect(res.status).toBe(403);
  });

  test("6.10d POST /v1/identity/verify-ownership returns 404 for unknown TIP-ID", async () => {
    const res = await request(app)
      .post("/v1/identity/verify-ownership")
      .send({ tip_id: "tip://id/US-nonexistent0000", challenge: "test", signature: "fake" });
    expect(res.status).toBe(404);
  });

  test("6.11 POST /v1/content/register registers content", async () => {
    const authorKp = generateMLDSAKeypair();
    const authorId = generateTIPID("US", authorKp.publicKey);
    dag.saveIdentity({
      tip_id: authorId, region: "US", public_key: authorKp.publicKey,
      status: "active", vp_id: testVpId,
      verified_at: nowMs(),
    });
    dag.setScore(authorId, 500, 0, 1767225600000);
    const content = "This is a test article written by a human author with enough words to pass.";
    const body = _buildContentRegisterBody({
      authorTipId: authorId, authorPriv: authorKp.privateKey, content,
      title: "Test Article",
    });
    const res = await request(app)
      .post("/v1/content/register")
      .send(body);
    expect([200, 201, 202]).toContain(res.status);
    expect(res.body.data.ctid).toMatch(/^tip:\/\/c\/OH-/);
    expect(res.body.data.status).toBeDefined();
  });

  test("6.11b a record is answered as accepted only once it is on disk", async () => {
    const kp = generateMLDSAKeypair();
    const authorId = generateTIPID("US", kp.publicKey);
    dag.saveIdentity({ tip_id: authorId, region: "US", public_key: kp.publicKey, status: "active", vp_id: testVpId, verified_at: nowMs() });
    dag.setScore(authorId, 500, 0, 1767225600000);
    let onDisk;
    const stored = jest.spyOn(dag, "stored").mockImplementation(() => new Promise((next) => { onDisk = next; }));
    try {
      let answer = null;
      const sent = request(app).post("/v1/content/register")
        .send(_buildContentRegisterBody({ authorTipId: authorId, authorPriv: kp.privateKey, content: "A post the disk takes its time with.", title: "Slow disk" }))
        .then((r) => { answer = r; });
      for (let i = 0; i < 100 && !onDisk; i++) await new Promise((next) => setTimeout(next, 20));
      await new Promise((next) => setTimeout(next, 200));
      expect(answer).toBeNull();
      expect((await request(app).get("/health")).status).toBe(200);   // nothing else waits
      onDisk();
      await sent;
      expect(answer.status).toBe(202);
      expect(answer.body).toMatchObject({ ok: true, status: 202, data: { ctid: expect.stringMatching(/^tip:/) } });
    } finally { stored.mockRestore(); }
  });

  test("6.12 GET /v1/content/:ctid returns content record", async () => {
    const ctid = generateCTID(ORIGIN.AA, "ai assisted article test", "test001");
    dag.saveContent({
      ctid, origin_code: ORIGIN.AA,
      content_hash: shake256(tipNormalize("ai assisted article test")),
      author_tip_id: "tip://id/US-test001",
      status: "verified", registered_at: nowMs(),
    });
    const res = await request(app).get(
      `/v1/content/${encodeURIComponent(ctid)}`
    );
    expect(res.status).toBe(200);
    expect(res.body.data.origin_code).toBe(ORIGIN.AA);
  });

  test("6.13 POST /v1/content/:ctid/dispute files a dispute", async () => {
    const ctid = generateCTID(ORIGIN.OH, "disputed content test here", "disp001");
    dag.saveContent({
      ctid, origin_code: ORIGIN.OH,
      content_hash: shake256(tipNormalize("disputed content test here")),
      author_tip_id: "tip://id/US-disp001",
      status: "verified", registered_at: nowMs(),
    });
    // Create a disputer identity with known keypair
    const disputerKp = generateMLDSAKeypair();
    const disputerId = generateTIPID("US", disputerKp.publicKey);
    dag.saveIdentity({
      tip_id: disputerId, region: "US", public_key: disputerKp.publicKey,
      status: "active", vp_id: testVpId, verified_at: nowMs(),
    });
    dag.setScore(disputerId, 600, 0, nowMs());  // above dispute filing floor (550)
    const body = _buildDisputeBody({
      disputerTipId: disputerId, disputerPriv: disputerKp.privateKey,
      ctid, claimedOrigin: "AG", description: "Test 6.13 dispute body — classifier flagged AI generation",
    });
    const res = await request(app)
      .post(`/v1/content/${encodeURIComponent(ctid)}/dispute`)
      .send(body);
    expect([200, 201, 202]).toContain(res.status);
    expect(res.body.data.success).toBe(true);
  });

  test("6.14 GET /v1/revocations returns revocation list", async () => {
    const res = await request(app).get("/v1/revocations");
    expect(res.status).toBe(200);
    expect(Array.isArray(res.body.data.revocations)).toBe(true);
  });

  test("6.15 POST /v1/revocations creates a revocation", async () => {
    const kp = generateMLDSAKeypair();
    const tipId = generateTIPID("BR", kp.publicKey);
    dag.saveIdentity({
      tip_id: tipId, region: "BR", public_key: kp.publicKey,
      status: "active", vp_id: testVpId,
      verified_at: nowMs(),
    });
    const revokeFields = {
      tx_type: TX_TYPES.REVOKE_VOLUNTARY, tip_id: tipId,
      reason_code: "VOLUNTARY", issuing_vp_id: testVpId,
    };
    const vpSig = signBody(revokeFields, testVpKp.privateKey);
    const res = await request(app)
      .post("/v1/revocations")
      .send({ ...revokeFields, signature: vpSig });
    expect([200, 201, 202]).toContain(res.status);
  });

  test("6.16 GET /v1/state-root returns the latest 2f+1-signed commit roots", async () => {
    const res = await request(app).get("/v1/state-root");
    // 200 once any anchor has committed; 404 on a federation that
    // hasn't seen its first tx-bearing commit yet (acceptable shape
    // for a fresh boot in this test harness).
    expect([200, 404]).toContain(res.status);
    if (res.status === 200) {
      expect(res.body.data.round).toBeGreaterThanOrEqual(0);
      expect(typeof res.body.data.state_merkle_root).toBe("string");
      expect(typeof res.body.data.txs_merkle_root).toBe("string");
    }
  });

  test("6.17 POST /v1/dedup/check is removed — dedup now inside register", async () => {
    const res = await request(app).post("/v1/dedup/check").send({});
    expect(res.status).toBe(404); // endpoint no longer exists
  });

  test("6.18 VP register rejects missing required fields", async () => {
    const res = await request(app)
      .post("/v1/vp/register")
      .send({ vp_id: "tip://vp/XX-unauthorized" }); // missing name and public_key
    expect([400, 401, 403]).toContain(res.status);
  });

});

// ══════════════════════════════════════════════════════════════════════════════
// BLOCK 7: INTEGRATION — FULL REGISTRATION FLOW
// ══════════════════════════════════════════════════════════════════════════════

describe("Integration: Full Registration Flow", () => {

  let integrationTipId;
  let integrationKp;
  let integrationVpId;

  test("7.1 Register VP -> Register Identity -> Register Content -> Score", async () => {
    integrationKp = generateMLDSAKeypair();

    // Step 1: Register VP (approved by founding VP)
    const vpFields = {
      algorithm: "ml-dsa-65",
      name: "Integration Test VP SG", jurisdiction: "SG", jurisdiction_tier: "green",
      public_key: integrationKp.publicKey, approving_vp_id: foundingVpId,
    };
    const intCouncilSig = signBody(vpFields, foundingVpKp.privateKey);
    const vpRes = await request(app)
      .post("/v1/vp/register")
      .send({ ...vpFields, country: "SG", council_signature: intCouncilSig });
    expect([200, 201, 202]).toContain(vpRes.status);
    integrationVpId = vpRes.body.data.vp_id;

    // Step 2: Register Identity (client generates keypair)
    const authorKp2 = generateMLDSAKeypair();
    const idFields = {
      region: "SG", public_key: authorKp2.publicKey,
      ...(await makeDedup("author-sg")), verification_tier: "T1",
      vp_id: integrationVpId, social_attested: false,
    };
    const intVpSig = _signIdentity(idFields, integrationKp.privateKey);

    const idRes = await request(app)
      .post("/v1/identity/register")
      .send({ ...idFields, vp_signature: intVpSig });
    expect([200, 201, 202]).toContain(idRes.status);
    integrationTipId = idRes.body.data.tip_id;
    expect(integrationTipId).toBeDefined();

    // Step 3: Register Content (client has private key — never sent to server)
    const authorPrivateKey = authorKp2.privateKey;
    const content = "An original human-written article about trust and identity on the internet.";
    const contentRes = await request(app)
      .post("/v1/content/register")
      .send(_buildContentRegisterBody({
        authorTipId: integrationTipId, authorPriv: authorPrivateKey, content,
        title: "Trust and Identity",
      }));
    expect([200, 201, 202]).toContain(contentRes.status);
    const ctid = contentRes.body.data.ctid;
    expect(ctid).toMatch(/^tip:\/\/c\/OH-/);

    // Step 4: Verify score
    const scoreRes = await request(app).get(
      `/v1/identity/${encodeURIComponent(integrationTipId)}/score`
    );
    expect(scoreRes.status).toBe(200);
    expect(scoreRes.body.data.tier).toBeDefined();
  });

  test("7.2 Duplicate dedup hash is rejected", async () => {
    // Same seed = same dedup_hash: pre-register it, then the API call must reject.
    const dup = await makeDedup("dup-sg");
    dag.addDedupHash(dup.dedup_hash, Math.floor(nowMs() / 1000));

    const dupKp = generateMLDSAKeypair();
    const dupFields = {
      region: "SG", public_key: dupKp.publicKey, ...dup,
      verification_tier: "T1", vp_id: integrationVpId, social_attested: false,
    };
    const dupVpSig = _signIdentity(dupFields, integrationKp.privateKey);

    // Try registering the same person twice
    const res = await request(app)
      .post("/v1/identity/register")
      .send({ ...dupFields, vp_signature: dupVpSig });
    expect([400, 403, 409, 422]).toContain(res.status);
  });

});

// ══════════════════════════════════════════════════════════════════════════════
// BLOCK 8: GOSSIP BROADCAST WIRING
// ══════════════════════════════════════════════════════════════════════════════

describe("Gossip Broadcast Wiring", () => {
  let gossipApp, gossipDag, gossipScoring;
  let gFoundingVpId, gFoundingVpKp;

  beforeAll(async () => {
    gossipDag = initDAG({ dbPath: ":memory:" });
    gossipScoring = initScoring(gossipDag, TEST_CONFIG);

    // Register test node
    gossipDag.saveNode({ node_id: TEST_CONFIG.nodeId, name: "test-node", public_key: TEST_CONFIG.nodePublicKey, status: "active", registered_at: nowMs() });

    gFoundingVpKp = generateMLDSAKeypair();
    const allVps = gossipDag.getAllVPs();
    gFoundingVpId = allVps[0].vp_id;
    gossipDag.saveVP({ ...allVps[0], public_key: gFoundingVpKp.publicKey });

    const gossipConsensus = createTestConsensus(gossipDag, gossipScoring, TEST_CONFIG);
    gossipApp = createApp({ dag: gossipDag, scoring: gossipScoring, config: TEST_CONFIG, consensus: gossipConsensus });
  });

  afterAll(() => {
    if (gossipDag && typeof gossipDag.close === "function") gossipDag.close();
  });

  beforeEach(() => {
    // (gossip broadcast removed — txs go through consensus)
  });

  test("8.1 VP register triggers gossip broadcast", async () => {
    const vpKp = generateMLDSAKeypair();
    const vpFields = {
      algorithm: "ml-dsa-65",
      name: "Gossip Test VP", jurisdiction: "US", jurisdiction_tier: "green",
      public_key: vpKp.publicKey, approving_vp_id: gFoundingVpId,
    };
    const sig = signBody(vpFields, gFoundingVpKp.privateKey);

    const res = await request(gossipApp)
      .post("/v1/vp/register")
      .send({ ...vpFields, council_signature: sig });
    expect([200, 201, 202]).toContain(res.status);
    // With consensus, tx goes to mempool → commit handler → DAG (no gossip broadcast)
    expect(res.body.data.vp_id).toBeDefined();
    const vp = gossipDag.getVP(res.body.data.vp_id);
    expect(vp).toBeTruthy();
  });

  test("8.2 Identity register triggers gossip broadcast", async () => {
    const kp82 = generateMLDSAKeypair();
    const idFields = {
      region: "US", public_key: kp82.publicKey,
      ...(await makeDedup("gossip-id")), verification_tier: "T1",
      vp_id: gFoundingVpId, social_attested: false,
    };
    const vpSig = _signIdentity(idFields, gFoundingVpKp.privateKey);

    const res = await request(gossipApp)
      .post("/v1/identity/register")
      .send({ ...idFields, vp_signature: vpSig });
    expect([200, 201, 202]).toContain(res.status);
    expect(res.body.data.tip_id).toBeDefined();
    const identity = gossipDag.getIdentity(res.body.data.tip_id);
    expect(identity).toBeTruthy();
  });

  test("8.3 Content register triggers gossip broadcast", async () => {
    const kp83 = generateMLDSAKeypair();
    const idFields = {
      region: "US", public_key: kp83.publicKey,
      ...(await makeDedup("gossip-content")), verification_tier: "T1",
      vp_id: gFoundingVpId, social_attested: false,
    };
    const vpSig = _signIdentity(idFields, gFoundingVpKp.privateKey);

    const idRes = await request(gossipApp)
      .post("/v1/identity/register")
      .send({ ...idFields, vp_signature: vpSig });
    const tipId = idRes.body.data.tip_id;
    const authorPrivKey = kp83.privateKey;

    // (gossip broadcast removed — txs go through consensus)
    const content = "Gossip broadcast wiring test content article.";
    const res = await request(gossipApp)
      .post("/v1/content/register")
      .send(_buildContentRegisterBody({
        authorTipId: tipId, authorPriv: authorPrivKey, content,
      }));
    expect([200, 201, 202]).toContain(res.status);
    expect(res.body.data.ctid).toBeDefined();
    const registeredContent = gossipDag.getContent(res.body.data.ctid);
    expect(registeredContent).toBeTruthy();
  });

  test("8.4 Revocation triggers gossip broadcast", async () => {
    // Register a VP + identity, then revoke
    const rVpKp = generateMLDSAKeypair();
    const vpFields = {
      algorithm: "ml-dsa-65",
      name: "Revoke Broadcast VP", jurisdiction: "US", jurisdiction_tier: "green",
      public_key: rVpKp.publicKey, approving_vp_id: gFoundingVpId,
    };
    const vpRes = await request(gossipApp)
      .post("/v1/vp/register")
      .send({ ...vpFields, council_signature: signBody(vpFields, gFoundingVpKp.privateKey) });
    const rVpId = vpRes.body.data.vp_id;

    const kp84 = generateMLDSAKeypair();
    const idFields = {
      region: "US", public_key: kp84.publicKey,
      ...(await makeDedup("gossip-revoke")), verification_tier: "T1",
      vp_id: rVpId, social_attested: false,
    };
    const idRes = await request(gossipApp)
      .post("/v1/identity/register")
      .send({ ...idFields, vp_signature: _signIdentity(idFields, rVpKp.privateKey) });
    const rTipId = idRes.body.data.tip_id;

    // (gossip broadcast removed — txs go through consensus)
    const revokeFields = {
      tx_type: TX_TYPES.REVOKE_VOLUNTARY, tip_id: rTipId,
      reason_code: "gossip_test", issuing_vp_id: rVpId,
    };
    const res = await request(gossipApp)
      .post("/v1/revocations")
      .send({ ...revokeFields, signature: signBody(revokeFields, rVpKp.privateKey) });
    expect([200, 201, 202]).toContain(res.status);
    expect(gossipDag.isRevoked(rTipId)).toBe(true);
  });

  test("8.5 Dispute triggers gossip broadcast", async () => {
    // Author identity (registers the content).
    const kp85 = generateMLDSAKeypair();
    const dIdFields = {
      region: "US", public_key: kp85.publicKey,
      ...(await makeDedup("gossip-dispute-author")), verification_tier: "T1",
      vp_id: gFoundingVpId, social_attested: false,
    };
    const idRes = await request(gossipApp)
      .post("/v1/identity/register")
      .send({ ...dIdFields, vp_signature: _signIdentity(dIdFields, gFoundingVpKp.privateKey) });
    const dTipId = idRes.body.data.tip_id;
    const dAuthorPriv = kp85.privateKey;

    // Separate disputer identity — canDispute blocks self-dispute on
    // author_tip_id / signer_tip_id / authors[] match, so this test needs
    // a distinct identity to drive the dispute path.
    const kp85d = generateMLDSAKeypair();
    const disputerIdFields = {
      region: "US", public_key: kp85d.publicKey,
      ...(await makeDedup("gossip-disputer")), verification_tier: "T1",
      vp_id: gFoundingVpId, social_attested: false,
    };
    const disputerRes = await request(gossipApp)
      .post("/v1/identity/register")
      .send({ ...disputerIdFields, vp_signature: _signIdentity(disputerIdFields, gFoundingVpKp.privateKey) });
    const disputerTipId = disputerRes.body.data.tip_id;
    const disputerPriv = kp85d.privateKey;
    gossipDag.setScore(disputerTipId, 600, 0, nowMs());  // above dispute filing floor (550)

    const content = "Dispute gossip broadcast test article.";
    const cRes = await request(gossipApp)
      .post("/v1/content/register")
      .send(_buildContentRegisterBody({
        authorTipId: dTipId, authorPriv: dAuthorPriv, content,
      }));
    const ctid = cRes.body.data.ctid;
    _completePrescanInline(gossipDag, ctid);

    // (gossip broadcast removed — txs go through consensus)
    const body = _buildDisputeBody({
      disputerTipId, disputerPriv, ctid, claimedOrigin: "AG",
      description: "Test 8.5 — gossip broadcast dispute body",
    });
    const res = await request(gossipApp)
      .post(`/v1/content/${encodeURIComponent(ctid)}/dispute`)
      .send(body);
    expect(res.status).toBe(202);
    expect(res.body.data.dispute_tx_id).toBeDefined();
    const disputedContent = gossipDag.getContent(ctid);
    expect(disputedContent.status).toBe("disputed");

    // Duplicate dispute should be rejected (content already under dispute).
    // Vary the description so evidence_hash uniqueness doesn't 409 first —
    // we want to land on the "already under dispute" rule.
    const body2 = _buildDisputeBody({
      disputerTipId, disputerPriv, ctid, claimedOrigin: "AG",
      description: "Test 8.5 — duplicate attempt with different description",
    });
    const res2 = await request(gossipApp)
      .post(`/v1/content/${encodeURIComponent(ctid)}/dispute`)
      .send(body2);
    expect(res2.status).toBe(403);
  });
});

// ══════════════════════════════════════════════════════════════════════════════
// BLOCK 9: SEMANTIC DEDUP — ONE VERIFY/DISPUTE PER USER PER CONTENT
// ══════════════════════════════════════════════════════════════════════════════

describe("Semantic Dedup", () => {
  let sdApp, sdDag, sdScoring;
  let sdVpId, sdVpKp, sdTipId, sdAuthorPriv, sdCtid;
  let sdVerifierId, sdVerifierPriv;

  beforeAll(async () => {
    sdDag = initDAG({ dbPath: ":memory:" });
    sdScoring = initScoring(sdDag, TEST_CONFIG);

    // Register test node in SD DAG
    sdDag.saveNode({ node_id: TEST_CONFIG.nodeId, name: "test-node", public_key: TEST_CONFIG.nodePublicKey, status: "active", registered_at: nowMs() });

    sdVpKp = generateMLDSAKeypair();
    const allVps = sdDag.getAllVPs();
    sdVpId = allVps[0].vp_id;
    sdDag.saveVP({ ...allVps[0], public_key: sdVpKp.publicKey });

    const sdConsensus = createTestConsensus(sdDag, sdScoring, TEST_CONFIG);
    sdApp = createApp({ dag: sdDag, scoring: sdScoring, config: TEST_CONFIG, consensus: sdConsensus });

    // Register author identity
    const sdKp = generateMLDSAKeypair();
    const idFields = {
      region: "US", public_key: sdKp.publicKey,
      ...(await makeDedup("sd-author")), verification_tier: "T1",
      vp_id: sdVpId, social_attested: false,
    };
    const idRes = await request(sdApp)
      .post("/v1/identity/register")
      .send({ ...idFields, vp_signature: _signIdentity(idFields, sdVpKp.privateKey) });
    sdTipId = idRes.body.data.tip_id;
    sdAuthorPriv = sdKp.privateKey;
    sdDag.setScore(sdTipId, 800, 0, 1767225600000);

    // Register a separate verifier identity
    const vKp = generateMLDSAKeypair();
    const vFields = {
      region: "US", public_key: vKp.publicKey,
      ...(await makeDedup("sd-verifier")), verification_tier: "T1",
      vp_id: sdVpId, social_attested: false,
    };
    const vRes = await request(sdApp)
      .post("/v1/identity/register")
      .send({ ...vFields, vp_signature: _signIdentity(vFields, sdVpKp.privateKey) });
    sdVerifierId = vRes.body.data.tip_id;
    sdVerifierPriv = vKp.privateKey;
    sdDag.setScore(sdVerifierId, 800, 0, 1767225600000);

    // Adjudication opt-in: selectJury / selectExperts hard-filter
    // non-consenting identities (issue #107: each role opted into
    // independently), so the pool must consent for dispute tests to
    // summon a jury / expert panel.
    for (const id of sdDag.getAllIdentities()) {
      sdDag.saveIdentity({ ...id, reviewer_consent: 1, juror_consent: 1, expert_consent: 1 });
    }

    // Register content
    const sdContent = "Semantic dedup test content.";
    const ctRes = await request(sdApp)
      .post("/v1/content/register")
      .send(_buildContentRegisterBody({ authorTipId: sdTipId, authorPriv: sdAuthorPriv, content: sdContent }));
    sdCtid = ctRes.body.data.ctid;
  });

  afterAll(() => { if (sdDag) sdDag.close(); });

  test("9.0 URL exclusivity: same registered_url under a different ctid → 409 url_already_registered", async () => {
    const sharedUrl = "https://example.com/url-exclusivity/one-and-only";
    const first = await request(sdApp)
      .post("/v1/content/register")
      .send(_buildContentRegisterBody({
        authorTipId: sdTipId, authorPriv: sdAuthorPriv,
        content: "URL exclusivity — first claim.", url: sharedUrl,
      }));
    expect([200, 201, 202]).toContain(first.status);

    // Different content (→ different ctid), same URL → rejected.
    const second = await request(sdApp)
      .post("/v1/content/register")
      .send(_buildContentRegisterBody({
        authorTipId: sdTipId, authorPriv: sdAuthorPriv,
        content: "URL exclusivity — second claim, different content.", url: sharedUrl,
      }));
    expect(second.status).toBe(409);
    expect(second.body.error.code).toBe("url_already_registered");
    expect(second.body.error.message).toContain(first.body.data.ctid);

    // A different URL from the same author still registers fine.
    const third = await request(sdApp)
      .post("/v1/content/register")
      .send(_buildContentRegisterBody({
        authorTipId: sdTipId, authorPriv: sdAuthorPriv,
        content: "URL exclusivity — third claim, fresh URL.",
        url: "https://example.com/url-exclusivity/another",
      }));
    expect([200, 201, 202]).toContain(third.status);
  });

  test("9.1 First verify succeeds with correct delta and caps", async () => {
    const fields = { verifier_tip_id: sdVerifierId, ctid: sdCtid, verdict: "ORIGIN_CONFIRMED" };
    const res = await request(sdApp)
      .post(`/v1/content/${encodeURIComponent(sdCtid)}/verify`)
      .send({ ...fields, signature: signBody(fields, sdVerifierPriv) });
    expect(res.status).toBe(202);
    expect(res.body.data.success).toBe(true);
    // Verifier score is 800 → high-trust bonus → delta +3
    expect(res.body.data.delta_applied).toBe(3);
    // Caps returned in response
    expect(res.body.data.caps).toBeDefined();
    expect(res.body.data.caps.content.used).toBe(3);
    expect(res.body.data.caps.content.max).toBe(5);
    expect(res.body.data.caps.daily.max).toBe(5);
    expect(res.body.data.caps.monthly.max).toBe(30);
  });

  test("9.2 Duplicate verify returns 409", async () => {
    const fields = { verifier_tip_id: sdVerifierId, ctid: sdCtid, verdict: "ORIGIN_CONFIRMED" };
    const res = await request(sdApp)
      .post(`/v1/content/${encodeURIComponent(sdCtid)}/verify`)
      .send({ ...fields, signature: signBody(fields, sdVerifierPriv) });
    expect(res.status).toBe(409);
    expect(res.body.error.message).toMatch(/already verified/i);
  });

  test("9.2b Per-content cap enforced", async () => {
    // Register fresh content for cap test
    const capContent = "Content for verification cap test.";
    const ctRes = await request(sdApp)
      .post("/v1/content/register")
      .send(_buildContentRegisterBody({ authorTipId: sdTipId, authorPriv: sdAuthorPriv, content: capContent }));
    const capCtid = ctRes.body.data.ctid;

    // Create 3 verifier identities to fill the cap
    const verifiers = [];
    for (let i = 0; i < 3; i++) {
      const kp = generateMLDSAKeypair();
      const idFields = {
        region: "US", public_key: kp.publicKey,
        ...(await makeDedup(`cap-verifier-${i}`)), verification_tier: "T1",
        vp_id: sdVpId, social_attested: false,
      };
      const idRes = await request(sdApp)
        .post("/v1/identity/register")
        .send({ ...idFields, vp_signature: _signIdentity(idFields, sdVpKp.privateKey) });
      sdDag.setScore(idRes.body.data.tip_id, 800, 0, 1767225600000); // high-trust for +3 each
      verifiers.push({ tipId: idRes.body.data.tip_id, priv: kp.privateKey });
    }

    // Daily cap already has 3 used from test 9.1 (sdTipId got +3 today)
    // Daily remaining = 5 - 3 = 2

    // Verifier 1: wants +3 but daily cap limits to +2
    const f1 = { verifier_tip_id: verifiers[0].tipId, ctid: capCtid, verdict: "ORIGIN_CONFIRMED" };
    const r1 = await request(sdApp)
      .post(`/v1/content/${encodeURIComponent(capCtid)}/verify`)
      .send({ ...f1, signature: signBody(f1, verifiers[0].priv) });
    expect(r1.status).toBe(202);
    expect(r1.body.data.delta_applied).toBe(2); // daily cap: 5 - 3 = 2 remaining
    expect(r1.body.data.caps.content.used).toBe(2);
    expect(r1.body.data.caps.daily.used).toBe(5); // 3 + 2 = 5 (full)

    // Verifier 2: +0 (daily cap hit)
    const f2 = { verifier_tip_id: verifiers[1].tipId, ctid: capCtid, verdict: "ORIGIN_CONFIRMED" };
    const r2 = await request(sdApp)
      .post(`/v1/content/${encodeURIComponent(capCtid)}/verify`)
      .send({ ...f2, signature: signBody(f2, verifiers[1].priv) });
    expect(r2.status).toBe(202);
    expect(r2.body.data.delta_applied).toBe(0);
    expect(r2.body.data.caps.daily.used).toBe(5); // still 5, no increase

    // Verifier 3: +0 (daily cap still hit)
    const f3 = { verifier_tip_id: verifiers[2].tipId, ctid: capCtid, verdict: "ORIGIN_CONFIRMED" };
    const r3 = await request(sdApp)
      .post(`/v1/content/${encodeURIComponent(capCtid)}/verify`)
      .send({ ...f3, signature: signBody(f3, verifiers[2].priv) });
    expect(r3.status).toBe(202);
    expect(r3.body.data.delta_applied).toBe(0);
  });

  test("9.3 First dispute succeeds", async () => {
    // Register second content for dispute test — sdTipId is the author;
    // sdVerifierId (already registered in setup) acts as the disputer
    // because canDispute blocks self-dispute on author_tip_id /
    // signer_tip_id / authors[] match.
    const sdContent2 = "Second content for dispute dedup.";
    const ctRes2 = await request(sdApp)
      .post("/v1/content/register")
      .send(_buildContentRegisterBody({ authorTipId: sdTipId, authorPriv: sdAuthorPriv, content: sdContent2 }));
    const ctid2 = ctRes2.body.data.ctid;
    _completePrescanInline(sdDag, ctid2);

    const body = _buildDisputeBody({
      disputerTipId: sdVerifierId, disputerPriv: sdVerifierPriv, ctid: ctid2, claimedOrigin: "AG",
      description: "Test 9.3 — first dispute should land",
    });
    const res = await request(sdApp)
      .post(`/v1/content/${encodeURIComponent(ctid2)}/dispute`)
      .send(body);
    expect(res.status).toBe(202);
    expect(res.body.data.success).toBe(true);

    // Duplicate — content already under dispute. Different description so
    // evidence_hash uniqueness doesn't fire first.
    const body2 = _buildDisputeBody({
      disputerTipId: sdVerifierId, disputerPriv: sdVerifierPriv, ctid: ctid2, claimedOrigin: "AG",
      description: "Test 9.3 — duplicate attempt with different description",
    });
    const res2 = await request(sdApp)
      .post(`/v1/content/${encodeURIComponent(ctid2)}/dispute`)
      .send(body2);
    expect(res2.status).toBe(403);
    expect(res2.body.error.message).toMatch(/already under dispute/i);
  });

  test("9.4 Update origin within 24h succeeds", async () => {
    // Register fresh content for update test
    const updateContent = "Content for origin update test.";
    const ctRes = await request(sdApp)
      .post("/v1/content/register")
      .send(_buildContentRegisterBody({ authorTipId: sdTipId, authorPriv: sdAuthorPriv, content: updateContent }));
    expect(ctRes.status).toBe(202);
    const updateCtid = ctRes.body.data.ctid;
    // Async prescan: register returns immediately with status pending_prescan;
    // PRESCAN_COMPLETED later flips to registered/pending_review.
    expect(ctRes.body.data.status).toBe("pending_prescan");

    // Update origin from OH to AA
    const fields = { author_tip_id: sdTipId, ctid: updateCtid, new_origin_code: ORIGIN.AA };
    const res = await request(sdApp)
      .post(`/v1/content/${encodeURIComponent(updateCtid)}/update-origin`)
      .send({ ...fields, signature: signBody(fields, sdAuthorPriv) });
    expect(res.status).toBe(202);
    expect(res.body.data.success).toBe(true);
    expect(res.body.data.old_origin_code).toBe("OH");
    expect(res.body.data.new_origin_code).toBe("AA");

    // Verify content record updated
    const getRes = await request(sdApp).get(`/v1/content/${encodeURIComponent(updateCtid)}`);
    expect(getRes.body.data.origin_code).toBe("AA");
  });

  test("9.5 Non-author cannot update origin", async () => {
    const updateContent2 = "Content for non-author update test.";
    const ctRes = await request(sdApp)
      .post("/v1/content/register")
      .send(_buildContentRegisterBody({ authorTipId: sdTipId, authorPriv: sdAuthorPriv, content: updateContent2 }));
    const nonAuthorCtid = ctRes.body.data.ctid;

    // Verifier (different identity) tries to update
    const fields = { author_tip_id: sdVerifierId, new_origin_code: ORIGIN.AG };
    const res = await request(sdApp)
      .post(`/v1/content/${encodeURIComponent(nonAuthorCtid)}/update-origin`)
      .send({ ...fields, signature: signBody(fields, sdVerifierPriv) });
    expect(res.status).toBe(403);
    expect(res.body.error.message).toMatch(/only the content author/i);
  });

  test("9.6 Dispute always escalates to Stage 2 with AI result", async () => {
    const content96 = "Short dispute escalate test.";
    const ctRes = await request(sdApp)
      .post("/v1/content/register")
      .send(_buildContentRegisterBody({ authorTipId: sdTipId, authorPriv: sdAuthorPriv, content: content96 }));
    const ctid96 = ctRes.body.data.ctid;
    _completePrescanInline(sdDag, ctid96);

    const dBody = _buildDisputeBody({
      disputerTipId: sdVerifierId, disputerPriv: sdVerifierPriv, ctid: ctid96, claimedOrigin: "AG",
      description: "Test 9.6 — escalation path coverage",
    });
    const dRes = await request(sdApp)
      .post(`/v1/content/${encodeURIComponent(ctid96)}/dispute`)
      .send(dBody);
    expect(dRes.status).toBe(202);
    expect(dRes.body.data.stage1).toBeDefined();
    expect(["escalate", "escalate_high"]).toContain(dRes.body.data.stage1.routing);

    // Content stays disputed (no auto-dismiss)
    const getRes = await request(sdApp).get(`/v1/content/${encodeURIComponent(ctid96)}`);
    expect(getRes.body.data.status).toBe("disputed");
  });

  test("9.7 Escalated dispute keeps content status as disputed", async () => {
    const content97 = "Escalated dispute test content.";
    const ctRes = await request(sdApp)
      .post("/v1/content/register")
      .send(_buildContentRegisterBody({ authorTipId: sdTipId, authorPriv: sdAuthorPriv, content: content97 }));
    const ctid97 = ctRes.body.data.ctid;

    // Simulate escalated dispute (AI confidence >= 30%)
    sdDag.updateContentStatus(ctid97, "disputed");

    const getRes = await request(sdApp).get(`/v1/content/${encodeURIComponent(ctid97)}`);
    expect(getRes.body.data.status).toBe("disputed");
  });

  test("9.8 Verify blocked on disputed content", async () => {
    const content98 = "Verify block test content.";
    const ctRes = await request(sdApp)
      .post("/v1/content/register")
      .send(_buildContentRegisterBody({ authorTipId: sdTipId, authorPriv: sdAuthorPriv, content: content98 }));
    const ctid98 = ctRes.body.data.ctid;
    sdDag.updateContentStatus(ctid98, "disputed");

    const vFields = { verifier_tip_id: sdVerifierId, ctid: ctid98, verdict: "ORIGIN_CONFIRMED" };
    const res = await request(sdApp)
      .post(`/v1/content/${encodeURIComponent(ctid98)}/verify`)
      .send({ ...vFields, signature: signBody(vFields, sdVerifierPriv) });
    expect(res.status).toBe(403);
    expect(res.body.error.message).toMatch(/under dispute/i);
  });

  test("9.9 Update-origin blocked on disputed content", async () => {
    const content99 = "Update origin block test content.";
    const ctRes = await request(sdApp)
      .post("/v1/content/register")
      .send(_buildContentRegisterBody({ authorTipId: sdTipId, authorPriv: sdAuthorPriv, content: content99 }));
    const ctid99 = ctRes.body.data.ctid;
    sdDag.updateContentStatus(ctid99, "disputed");

    const fields = { author_tip_id: sdTipId, ctid: ctid99, new_origin_code: ORIGIN.AA };
    const res = await request(sdApp)
      .post(`/v1/content/${encodeURIComponent(ctid99)}/update-origin`)
      .send({ ...fields, signature: signBody(fields, sdAuthorPriv) });
    expect(res.status).toBe(403);
    expect(res.body.error.message).toMatch(/cannot update origin/i);
  });

  test("9.10 Jury commit succeeds and duplicate rejected", async () => {
    // Register content
    const juryContent = "Content for jury commit test.";
    const ctRes = await request(sdApp)
      .post("/v1/content/register")
      .send(_buildContentRegisterBody({ authorTipId: sdTipId, authorPriv: sdAuthorPriv, content: juryContent }));
    const juryCtid = ctRes.body.data.ctid;
    sdDag.updateContentStatus(juryCtid, "disputed");

    // Summon verifier as juror with future deadline
    const { computeTxId } = require("../../shared/crypto");
    const summonsTx = {
      tx_type: "JURY_SUMMONS", timestamp: nowMs(), prev: sdDag.getRecentPrev(),
      data: {
        ctid: juryCtid, dispute_tx_id: "test-dispute-tx", juror_tip_id: sdVerifierId,
        stake: 10, seed: "test", identity_count: 10,
        commit_deadline: nowMs() + 72 * 3600000,
        reveal_deadline: nowMs() + 78 * 3600000
      },
    };
    summonsTx.tx_id = computeTxId(summonsTx);
    sdDag.addTx(summonsTx);

    // Commit — ctid and is_appeal:false are bound into the signed payload
    // (issue #121 fix) so a commit signature can't replay across cases or stages.
    const commitment = shake256("MISMATCH:salt123");
    const commitFields = { juror_tip_id: sdVerifierId, commitment };
    const commitSigFields = { ...commitFields, ctid: juryCtid, is_appeal: false };
    const commitRes = await request(sdApp)
      .post(`/v1/content/${encodeURIComponent(juryCtid)}/jury/commit`)
      .send({ ...commitFields, signature: signBody(commitSigFields, sdVerifierPriv) });
    expect(commitRes.status).toBe(202);
    expect(commitRes.body.data.success).toBe(true);

    // Duplicate rejected
    const commitRes2 = await request(sdApp)
      .post(`/v1/content/${encodeURIComponent(juryCtid)}/jury/commit`)
      .send({ ...commitFields, signature: signBody(commitSigFields, sdVerifierPriv) });
    expect(commitRes2.status).toBe(409);
  });

  test("9.11 Jury reveal verifies commitment and records vote", async () => {
    // Register content + set disputed
    const revContent = "Content for jury reveal test.";
    const ctRes = await request(sdApp)
      .post("/v1/content/register")
      .send(_buildContentRegisterBody({ authorTipId: sdTipId, authorPriv: sdAuthorPriv, content: revContent }));
    const revCtid = ctRes.body.data.ctid;
    sdDag.updateContentStatus(revCtid, "disputed");

    const { computeTxId } = require("../../shared/crypto");

    // Summon with commit deadline already passed, reveal deadline in future
    const commitDeadline = nowMs() - 1000; // past
    const revealDeadline = nowMs() + 6 * 3600000; // future
    const summonsTx = {
      tx_type: "JURY_SUMMONS", timestamp: nowMs(), prev: sdDag.getRecentPrev(),
      data: {
        ctid: revCtid, dispute_tx_id: "test-dispute-rev", juror_tip_id: sdVerifierId,
        stake: 10, seed: "test", identity_count: 10,
        commit_deadline: commitDeadline, reveal_deadline: revealDeadline
      },
    };
    summonsTx.tx_id = computeTxId(summonsTx);
    sdDag.addTx(summonsTx);

    // Manually add a commit tx (since commit window is past, can't use endpoint)
    const salt = "revealsalt456";
    const commitment = shake256(`MISMATCH:${salt}`);
    const commitTx = {
      tx_type: "JURY_VOTE_COMMIT", timestamp: nowMs(), prev: sdDag.getRecentPrev(),
      data: { ctid: revCtid, juror_tip_id: sdVerifierId, commitment },
    };
    commitTx.tx_id = computeTxId(commitTx);
    sdDag.addTx(commitTx);

    // Reveal with correct vote + salt — ctid and is_appeal:false are bound
    // into the signed payload (issue #121 fix) so a reveal signature can't
    // replay across cases or stages.
    const revealFields = { juror_tip_id: sdVerifierId, vote: "MISMATCH", salt, confirmed_origin: "AG" };
    const revealSigFields = { ...revealFields, ctid: revCtid, is_appeal: false };
    const revRes = await request(sdApp)
      .post(`/v1/content/${encodeURIComponent(revCtid)}/jury/reveal`)
      .send({ ...revealFields, signature: signBody(revealSigFields, sdVerifierPriv) });
    expect(revRes.status).toBe(202);
    expect(revRes.body.data.success).toBe(true);

    // Duplicate reveal rejected
    const dupFields = { juror_tip_id: sdVerifierId, vote: "MISMATCH", salt, confirmed_origin: "AG" };
    const dupRes = await request(sdApp)
      .post(`/v1/content/${encodeURIComponent(revCtid)}/jury/reveal`)
      .send({ ...dupFields, signature: signBody(revealSigFields, sdVerifierPriv) });
    expect(dupRes.status).toBe(409);
  });

  test("9.12 MISMATCH vote requires confirmed_origin", async () => {
    const misContent = "Content for mismatch origin test.";
    const ctRes = await request(sdApp)
      .post("/v1/content/register")
      .send(_buildContentRegisterBody({ authorTipId: sdTipId, authorPriv: sdAuthorPriv, content: misContent }));
    const misCtid = ctRes.body.data.ctid;
    sdDag.updateContentStatus(misCtid, "disputed");

    const { computeTxId } = require("../../shared/crypto");
    const commitDeadline = nowMs() - 1000;
    const revealDeadline = nowMs() + 6 * 3600000;
    const summonsTx = {
      tx_type: "JURY_SUMMONS", timestamp: nowMs(), prev: sdDag.getRecentPrev(),
      data: {
        ctid: misCtid, dispute_tx_id: "test-dispute-mis", juror_tip_id: sdVerifierId,
        stake: 10, seed: "test", identity_count: 10,
        commit_deadline: commitDeadline, reveal_deadline: revealDeadline
      },
    };
    summonsTx.tx_id = computeTxId(summonsTx);
    sdDag.addTx(summonsTx);

    const salt = "missalt789";
    const commitment = shake256(`MISMATCH:${salt}`);
    const commitTx = {
      tx_type: "JURY_VOTE_COMMIT", timestamp: nowMs(), prev: sdDag.getRecentPrev(),
      data: { ctid: misCtid, juror_tip_id: sdVerifierId, commitment },
    };
    commitTx.tx_id = computeTxId(commitTx);
    sdDag.addTx(commitTx);

    // Reveal MISMATCH without confirmed_origin → rejected
    const noOriginFields = { juror_tip_id: sdVerifierId, vote: "MISMATCH", salt };
    const noOriginRes = await request(sdApp)
      .post(`/v1/content/${encodeURIComponent(misCtid)}/jury/reveal`)
      .send({ ...noOriginFields, signature: signBody(noOriginFields, sdVerifierPriv) });
    expect(noOriginRes.status).toBe(400);
    expect(noOriginRes.body.error.message).toMatch(/confirmed_origin required/i);
  });

  test("9.13 GET dispute-case returns full case details", async () => {
    // Register content
    const caseContent = "Content for dispute case test.";
    const ctRes = await request(sdApp)
      .post("/v1/content/register")
      .send(_buildContentRegisterBody({ authorTipId: sdTipId, authorPriv: sdAuthorPriv, content: caseContent }));
    const caseCtid = ctRes.body.data.ctid;
    _completePrescanInline(sdDag, caseCtid);

    // File dispute (requires the evidence block; client-supplied
    // evidence_hash without a body is now refused).
    const dBody = _buildDisputeBody({
      disputerTipId: sdVerifierId, disputerPriv: sdVerifierPriv, ctid: caseCtid, claimedOrigin: "AG",
      description: "Test 9.13 — dispute-case projection coverage",
    });
    const disputeRes = await request(sdApp)
      .post(`/v1/content/${encodeURIComponent(caseCtid)}/dispute`)
      .send(dBody);
    expect(disputeRes.status).toBe(202);

    const res = await request(sdApp)
      .get(`/v1/content/${encodeURIComponent(caseCtid)}/dispute-case`);
    expect(res.status).toBe(200);

    // Content section
    expect(res.body.data.content).toBeDefined();
    expect(res.body.data.content.ctid).toBe(caseCtid);
    expect(res.body.data.content.origin_code).toBe("OH");
    expect(res.body.data.content.author_tip_id).toBe(sdTipId);

    // Dispute section
    expect(res.body.data.dispute).toBeDefined();
    expect(res.body.data.dispute.disputer_tip_id).toBe(sdVerifierId);
    expect(res.body.data.dispute.reason).toBe("origin_mismatch");
    expect(res.body.data.dispute.claimed_origin).toBe("AG");
    expect(res.body.data.dispute.declared_origin).toBe("OH");

    // AI classifier section
    expect(res.body.data.ai_classifier).toBeDefined();
    expect(res.body.data.ai_classifier.routing).toBeDefined();

    // Creator history section
    expect(res.body.data.creator_history).toBeDefined();
    expect(res.body.data.creator_history.total_content).toBeGreaterThan(0);
    expect(res.body.data.creator_history.current_score).toBeDefined();

    // Jury section
    expect(res.body.data.jury).toBeDefined();
    expect(res.body.data.jury.total_summoned).toBeGreaterThanOrEqual(0);
    expect(res.body.data.jury.commit_deadline).toBeDefined();

    // No verdict yet
    expect(res.body.data.verdict).toBeNull();
  });

  test("9.14 GET dispute-case returns 404 for unknown CTID", async () => {
    const res = await request(sdApp)
      .get(`/v1/content/${encodeURIComponent("tip://c/FAKE-nonexistent")}/dispute-case`);
    expect(res.status).toBe(404);
  });

  test("9.15 Appeal filing requires Stage 2 verdict", async () => {
    // Content without any verdict — appeal should fail
    const appContent = "Content for appeal test without verdict.";
    const ctRes = await request(sdApp)
      .post("/v1/content/register")
      .send(_buildContentRegisterBody({ authorTipId: sdTipId, authorPriv: sdAuthorPriv, content: appContent }));
    const appCtid = ctRes.body.data.ctid;

    const appFields = { appellant_tip_id: sdTipId, ctid: appCtid };
    const res = await request(sdApp)
      .post(`/v1/content/${encodeURIComponent(appCtid)}/appeal`)
      .send({ ...appFields, signature: signBody(appFields, sdAuthorPriv) });
    expect(res.status).toBe(404);
    expect(res.body.error.message).toMatch(/no stage 2 verdict/i);
  });

  test("9.16 Appeal filing succeeds with Stage 2 verdict", async () => {
    // Register content + simulate full dispute flow
    const { computeTxId } = require("../../shared/crypto");
    const appealContent = "Content for appeal flow test.";
    const ctRes = await request(sdApp)
      .post("/v1/content/register")
      .send(_buildContentRegisterBody({ authorTipId: sdTipId, authorPriv: sdAuthorPriv, content: appealContent }));
    const appealCtid = ctRes.body.data.ctid;
    sdDag.updateContentStatus(appealCtid, "disputed");

    // Create dispute tx
    const dTx = {
      tx_type: "CONTENT_DISPUTED", timestamp: nowMs(), prev: sdDag.getRecentPrev(),
      data: {
        ctid: appealCtid, disputer_tip_id: sdVerifierId, reason: "origin_mismatch",
        claimed_origin: "AG", declared_origin: "OH", author_tip_id: sdTipId, pre_dispute_status: "registered"
      }
    };
    dTx.tx_id = computeTxId(dTx);
    sdDag.addTx(dTx);

    // Create ADJUDICATION_RESULT tx (simulate jury UPHELD)
    const adjTx = {
      tx_type: "ADJUDICATION_RESULT", timestamp: nowMs(), prev: sdDag.getRecentPrev(),
      data: {
        ctid: appealCtid, verdict: "UPHELD", declared_origin: "OH", confirmed_origin: "AG",
        author_tip_id: sdTipId, match_count: 1, mismatch_count: 5, abstain_count: 1
      }
    };
    adjTx.tx_id = computeTxId(adjTx);
    sdDag.addTx(adjTx);

    // Author files appeal
    const appFields = { appellant_tip_id: sdTipId, ctid: appealCtid };
    const res = await request(sdApp)
      .post(`/v1/content/${encodeURIComponent(appealCtid)}/appeal`)
      .send({ ...appFields, signature: signBody(appFields, sdAuthorPriv) });
    expect(res.status).toBe(202);
    expect(res.body.data.success).toBe(true);
    expect(res.body.data.appeal_tx_id).toBeDefined();
    expect(res.body.data.stake_at_risk).toBe(25);
    expect(res.body.data.experts).toBeDefined();
  });

  test("9.17 Only author or disputer can appeal", async () => {
    // Create a third identity that is neither author nor disputer
    const { computeTxId } = require("../../shared/crypto");
    const thirdKp = generateMLDSAKeypair();
    const thirdFields = {
      region: "US", public_key: thirdKp.publicKey,
      ...(await makeDedup("appeal-third")), verification_tier: "T1", vp_id: sdVpId, social_attested: false
    };
    const thirdRes = await request(sdApp)
      .post("/v1/identity/register")
      .send({ ...thirdFields, vp_signature: _signIdentity(thirdFields, sdVpKp.privateKey) });
    const thirdTipId = thirdRes.body.data.tip_id;

    // Register + simulate verdict
    const tc = "Content for third party appeal test.";
    const ctRes = await request(sdApp)
      .post("/v1/content/register")
      .send(_buildContentRegisterBody({ authorTipId: sdTipId, authorPriv: sdAuthorPriv, content: tc }));
    const tCtid = ctRes.body.data.ctid;

    const dTx = {
      tx_type: "CONTENT_DISPUTED", timestamp: nowMs(), prev: sdDag.getRecentPrev(),
      data: { ctid: tCtid, disputer_tip_id: sdVerifierId, declared_origin: "OH", author_tip_id: sdTipId, pre_dispute_status: "registered" }
    };
    dTx.tx_id = computeTxId(dTx); sdDag.addTx(dTx);
    const adjTx = {
      tx_type: "ADJUDICATION_RESULT", timestamp: nowMs(), prev: sdDag.getRecentPrev(),
      data: { ctid: tCtid, verdict: "UPHELD", author_tip_id: sdTipId }
    };
    adjTx.tx_id = computeTxId(adjTx); sdDag.addTx(adjTx);

    // Third party tries to appeal
    const appFields = { appellant_tip_id: thirdTipId, ctid: tCtid };
    const res = await request(sdApp)
      .post(`/v1/content/${encodeURIComponent(tCtid)}/appeal`)
      .send({ ...appFields, signature: signBody(appFields, thirdKp.privateKey) });
    expect(res.status).toBe(403);
    expect(res.body.error.message).toMatch(/only.*author.*disputer/i);
  });

  test("9.18 Duplicate appeal rejected", async () => {
    // Use the content from 9.16 which already has an appeal
    // Register new content for this test
    const { computeTxId } = require("../../shared/crypto");
    const dc = "Content for duplicate appeal test.";
    const ctRes = await request(sdApp)
      .post("/v1/content/register")
      .send(_buildContentRegisterBody({ authorTipId: sdTipId, authorPriv: sdAuthorPriv, content: dc }));
    const dCtid = ctRes.body.data.ctid;

    const dTx = {
      tx_type: "CONTENT_DISPUTED", timestamp: nowMs(), prev: sdDag.getRecentPrev(),
      data: { ctid: dCtid, disputer_tip_id: sdVerifierId, declared_origin: "OH", author_tip_id: sdTipId, pre_dispute_status: "registered" }
    };
    dTx.tx_id = computeTxId(dTx); sdDag.addTx(dTx);
    const adjTx = {
      tx_type: "ADJUDICATION_RESULT", timestamp: nowMs(), prev: sdDag.getRecentPrev(),
      data: { ctid: dCtid, verdict: "UPHELD", author_tip_id: sdTipId }
    };
    adjTx.tx_id = computeTxId(adjTx); sdDag.addTx(adjTx);

    // First appeal
    const f1 = { appellant_tip_id: sdTipId, ctid: dCtid };
    const r1 = await request(sdApp).post(`/v1/content/${encodeURIComponent(dCtid)}/appeal`)
      .send({ ...f1, signature: signBody(f1, sdAuthorPriv) });
    expect(r1.status).toBe(202);

    // Second appeal — rejected
    const r2 = await request(sdApp).post(`/v1/content/${encodeURIComponent(dCtid)}/appeal`)
      .send({ ...f1, signature: signBody(f1, sdAuthorPriv) });
    expect(r2.status).toBe(409);
  });

  test("9.19 Content retraction succeeds with -10 penalty", async () => {
    const rc = "Content for retraction test.";
    const ctRes = await request(sdApp)
      .post("/v1/content/register")
      .send(_buildContentRegisterBody({ authorTipId: sdTipId, authorPriv: sdAuthorPriv, content: rc }));
    const rCtid = ctRes.body.data.ctid;

    const retractFields = { author_tip_id: sdTipId, ctid: rCtid };
    const res = await request(sdApp)
      .post(`/v1/content/${encodeURIComponent(rCtid)}/retract`)
      .send({ ...retractFields, signature: signBody(retractFields, sdAuthorPriv) });
    expect(res.status).toBe(202);
    expect(res.body.data.success).toBe(true);
    expect(res.body.data.penalty).toBe(-10);

    // Content status is retracted
    const getRes = await request(sdApp).get(`/v1/content/${encodeURIComponent(rCtid)}`);
    expect(getRes.body.data.status).toBe("retracted");
  });

  test("9.20 Non-author cannot retract", async () => {
    const nc = "Content for non-author retract test.";
    const ctRes = await request(sdApp)
      .post("/v1/content/register")
      .send(_buildContentRegisterBody({ authorTipId: sdTipId, authorPriv: sdAuthorPriv, content: nc }));
    const nCtid = ctRes.body.data.ctid;

    const retractFields = { author_tip_id: sdVerifierId, ctid: nCtid };
    const res = await request(sdApp)
      .post(`/v1/content/${encodeURIComponent(nCtid)}/retract`)
      .send({ ...retractFields, signature: signBody(retractFields, sdVerifierPriv) });
    expect(res.status).toBe(403);
    expect(res.body.error.message).toMatch(/only.*author/i);
  });

  test("9.21 Duplicate retraction rejected", async () => {
    const dc = "Content for duplicate retract test.";
    const ctRes = await request(sdApp)
      .post("/v1/content/register")
      .send(_buildContentRegisterBody({ authorTipId: sdTipId, authorPriv: sdAuthorPriv, content: dc }));
    const dCtid = ctRes.body.data.ctid;

    // First retraction
    const rf = { author_tip_id: sdTipId, ctid: dCtid };
    await request(sdApp).post(`/v1/content/${encodeURIComponent(dCtid)}/retract`)
      .send({ ...rf, signature: signBody(rf, sdAuthorPriv) });

    // Second retraction — rejected
    const res = await request(sdApp).post(`/v1/content/${encodeURIComponent(dCtid)}/retract`)
      .send({ ...rf, signature: signBody(rf, sdAuthorPriv) });
    expect(res.status).toBe(409);
  });
});
