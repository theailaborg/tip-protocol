/**
 * @file @tip-protocol/node/src/schemas/register-identity.js
 * @description Canonical schema for `REGISTER_IDENTITY` — VP-attested
 * identity registration.
 *
 * Single source of truth for the canonical-payload shape the VP signs
 * over, the validateRequest envelope gate, and the verifyTx
 * consensus-replay verifier. Both identity-service.register (API time)
 * and commit-handler (consensus replay) import this module — the field
 * list, default-fill rules, and verifier all live here.
 *
 * Quick summary of the 12 signed fields (alphabetical):
 *
 *   algorithm         string,       new key's algorithm (default ml-dsa-65)
 *   biometric_commit  string,       optional (VP-attested face-template SHAKE-256 hex; strip-when-absent)
 *   creator_name      string,       optional (VP-attested display name)
 *   dedup_hash        string,       required (Poseidon field element from ZK proof)
 *   org_id_basis      string,       optional ("lab_issued" only; organizations; strip-when-absent)
 *   org_type          string,       optional (organization identities only; strip-when-absent)
 *   public_key        string,       required (raw ML-DSA-65 hex, 3904 chars)
 *   region            string,       default "US", uppercased
 *   tip_id_type       string,       default "personal" (enum: personal/organization)
 *   verification_tier string,       default "T1" (T1/T2/T3/T4)
 *   vp_id             string,       required (tip://vp/...)
 *   zk_proof          object,       required (Groth16 {pi_a, pi_b, pi_c, ...})
 *
 * Required fields are always present in the canonical payload; the
 * optional creator_name is OMITTED (not emitted as null) when the VP
 * didn't attest a name: buildSignedPayload strips null/undefined, and
 * signer and verifier both go through this builder so the bytes agree.
 *
 * NOTE: No `cna` field on this payload. CNA is the Canonical Content
 * Normalization Algorithm — it operates on raw content bytes for
 * REGISTER_CONTENT's `content_hash`. REGISTER_IDENTITY has no content
 * to normalize, so there is no CNA version to declare here.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const {
  signPayload, verifyPayload, schemaError, assertStorable, canonicalJson, assertBounded,
} = require("./_common");
const { ISO_3166_ALPHA2 } = require("../../../shared/constants");

// identities.region is varchar(8). The signing path keeps only this 2-8 bound so
// already-committed values still verify on replay; new registrations are held
// to ISO 3166-1 alpha-2 at the API gate in validateRequest.
const REGION_SPEC = Object.freeze({
  field: "region", max: 8,
  pattern: /^[A-Z0-9-]{2,8}$/, describe: "2-8 uppercase letters, digits or hyphens",
});

function _boundedRegion(region) {
  if (typeof region !== "string") return "US";
  const upper = region.toUpperCase();
  assertBounded(upper, REGION_SPEC);
  return upper;
}
const { buildSignedPayload } = require("../../../shared/crypto");
const { nowMs } = require("../../../shared/time");
const {
  TX_TYPES, TIP_ID_TYPES, TIP_ID_TYPE_VALUES,
  SIGNATURE_SCOPE, SIGNED_BY_KIND,
  SIGNATURE_ALGORITHM_VALUES, SIGNATURE_ALGORITHM_DEFAULT,
  ORG_ID_BASIS, LAB_ISSUED_ORGS, BN254_SCALAR_FIELD,
} = require("../../../shared/constants");

// One spelling per field element: snarkjs parses "0123" as 123, so a padded
// copy of a registered hash would pass its proof and miss the exact-string dedup check.
function isCanonicalDedupHash(v) {
  return typeof v === "string" && /^(0|[1-9][0-9]{0,77})$/.test(v) && BigInt(v) < BN254_SCALAR_FIELD;
}

const TX_TYPE = TX_TYPES.REGISTER_IDENTITY;

// GH #51 — unified signature storage contract.
// VP signs the canonical payload produced by `buildSigningPayload`
// (defined below — single source of truth for which fields are signed).
const SIGNATURE_SCOPE_VALUE = SIGNATURE_SCOPE.BODY;
const SIGNED_BY = SIGNED_BY_KIND.VP;

const VERIFICATION_TIERS = Object.freeze(["T1", "T2", "T3", "T4"]);

/**
 * Verify the VP referenced by `vp_id` exists and is active on the DAG.
 * Throws structured error on missing / inactive. Returns the VP record
 * (carries `.public_key` for signature verification).
 */
function resolveVP(vpId, dag) {
  const vp = dag.getVP(vpId);
  if (!vp) {
    throw schemaError(412, `VP not registered on DAG: ${vpId}`, "vp_not_registered");
  }
  if (vp.status !== "active") {
    throw schemaError(403, `VP is not active: ${vpId} (status: ${vp.status})`, "vp_inactive");
  }
  return vp;
}

/**
 * Request-envelope validator for POST /v1/identity/register. Runs
 * before any crypto work. Covers:
 *
 *   1. Shape — public_key, dedup_hash, zk_proof, vp_id, vp_signature
 *      presence + basic types
 *   2. tip_id_type, verification_tier enums (if present)
 *   3. DAG presence — VP MUST exist and be active
 *
 * Throws `{ status, error, code }` shaped errors. Void return — the
 * caller fetches the VP record itself via `resolveVP` once validation
 * has passed.
 */
function validateRequest(body, deps) {
  if (!body || typeof body !== "object") {
    throw schemaError(400, "request body is required", "body_invalid");
  }
  // Uppercased before the checks so the client may send either case.
  if (typeof body.region === "string") {
    const region = body.region.toUpperCase();
    assertBounded(region, REGION_SPEC);
    if (!ISO_3166_ALPHA2.has(region)) {
      throw schemaError(400, `region must be an ISO 3166-1 alpha-2 country code (got "${region}")`, "region_invalid");
    }
  }
  if (typeof body.public_key !== "string" || body.public_key.length === 0) {
    throw schemaError(400, "public_key is required (hex-encoded ML-DSA-65)", "public_key_required");
  }
  if (typeof body.dedup_hash !== "string" || body.dedup_hash.length === 0) {
    throw schemaError(400, "dedup_hash is required", "dedup_hash_required");
  }
  if (!body.zk_proof || typeof body.zk_proof !== "object" || Array.isArray(body.zk_proof)) {
    throw schemaError(400, "zk_proof is required (Groth16 proof object)", "zk_proof_required");
  }
  if (typeof body.vp_id !== "string" || !body.vp_id.startsWith("tip://vp/")) {
    throw schemaError(400, "vp_id is required (tip://vp/...)", "vp_id_required");
  }
  if (typeof body.vp_signature !== "string" || body.vp_signature.length === 0) {
    throw schemaError(400, "vp_signature is required", "vp_signature_required");
  }
  if (body.tip_id_type !== undefined && !TIP_ID_TYPE_VALUES.includes(body.tip_id_type)) {
    throw schemaError(
      400,
      `tip_id_type must be one of ${TIP_ID_TYPE_VALUES.join(", ")}`,
      "tip_id_type_invalid",
    );
  }
  if (body.verification_tier !== undefined && !VERIFICATION_TIERS.includes(body.verification_tier)) {
    throw schemaError(
      400,
      `verification_tier must be one of ${VERIFICATION_TIERS.join(", ")}`,
      "verification_tier_invalid",
    );
  }
  // creator_name shape gate — must be either absent / null, or a
  // non-empty string. Empty string + non-string types are rejected so
  // the VP can't silently produce canonical bytes that disagree with
  // the server's reconstruction (signature would fail otherwise).
  if (body.creator_name !== undefined && body.creator_name !== null) {
    if (typeof body.creator_name !== "string" || body.creator_name.length === 0) {
      throw schemaError(
        400,
        "creator_name must be a non-empty string (omit or send null when not attested)",
        "creator_name_invalid",
      );
    }
    assertStorable("creator_name", body.creator_name);
  }
  // Organizations MUST attest a display name — orgs without a public
  // name aren't useful (can't claim domains, can't credibly publish).
  if (body.tip_id_type === TIP_ID_TYPES.ORGANIZATION
    && (typeof body.creator_name !== "string" || body.creator_name.length === 0)) {
    throw schemaError(
      400,
      "creator_name is required for tip_id_type='organization'",
      "creator_name_required",
    );
  }
  // biometric_commit shape gate — absent/null, or a 64-char lowercase hex.
  if (body.biometric_commit !== undefined && body.biometric_commit !== null) {
    if (typeof body.biometric_commit !== "string" || !/^[0-9a-f]{64}$/.test(body.biometric_commit)) {
      throw schemaError(400, "biometric_commit must be a 64-char lowercase hex string", "biometric_commit_invalid");
    }
  }
  checkActivationRules(body, Number.isFinite(deps.now) ? deps.now : nowMs(), deps);
  // DAG presence — VP must exist and be active.
  resolveVP(body.vp_id, deps.dag);
}

// Commit-rule changes, identical on the API and at commit. Before activation every
// node refuses org_id_basis (a node not yet upgraded drops it from the signed bytes).
function checkActivationRules(d, atMs, opts = {}) {
  const opensAt = Number.isFinite(opts.labIssuedOrgsActivationMs)
    ? opts.labIssuedOrgsActivationMs : LAB_ISSUED_ORGS.ACTIVATION_MS;
  const open = atMs >= opensAt;
  if (d.org_id_basis != null && !open) {
    throw schemaError(409, "Lab-issued organizations are not accepted yet", "org_id_basis_not_open");
  }
  if (open && !isCanonicalDedupHash(d.dedup_hash)) {
    throw schemaError(400, "dedup_hash must be a canonical decimal field element", "dedup_hash_invalid");
  }
}

/**
 * Build the canonical signed payload (8 required fields always present;
 * defaults fill in for omitted optionals). The 4 optional fields
 * (biometric_commit, creator_name, org_type, org_id_basis) are stripped when
 * absent, so the payload carries 8-12 keys. Reject-on-extra: picks exactly these keys.
 */
function buildSigningPayload(input) {
  if (!input || typeof input !== "object") {
    throw schemaError(400, "input must be an object", "input_invalid");
  }
  // Required-no-default fields (the canonical payload can't form without these).
  if (typeof input.public_key !== "string") {
    throw schemaError(400, "public_key is required", "public_key_required");
  }
  if (typeof input.dedup_hash !== "string") {
    throw schemaError(400, "dedup_hash is required", "dedup_hash_required");
  }
  if (!input.zk_proof || typeof input.zk_proof !== "object" || Array.isArray(input.zk_proof)) {
    throw schemaError(400, "zk_proof is required", "zk_proof_required");
  }
  if (typeof input.vp_id !== "string") {
    throw schemaError(400, "vp_id is required", "vp_id_required");
  }

  // tip_id_type default "personal"; enum-locked.
  const tipIdType = input.tip_id_type == null ? TIP_ID_TYPES.PERSONAL : input.tip_id_type;
  if (!TIP_ID_TYPE_VALUES.includes(tipIdType)) {
    throw schemaError(
      400,
      `tip_id_type must be one of ${TIP_ID_TYPE_VALUES.join(", ")}`,
      "tip_id_type_invalid",
    );
  }

  // verification_tier default T1; enum-locked.
  const verificationTier = input.verification_tier == null ? "T1" : input.verification_tier;
  if (!VERIFICATION_TIERS.includes(verificationTier)) {
    throw schemaError(
      400,
      `verification_tier must be one of ${VERIFICATION_TIERS.join(", ")}`,
      "verification_tier_invalid",
    );
  }

  // GH #60: algorithm bound to the public_key. Default ml-dsa-65;
  // enum-locked so unknown values reject before signing. Binding it
  // into the VP-signed canonical bytes means an attacker can't
  // post-hoc claim the same pubkey under a different algorithm — the
  // VP's attestation covers the (key, algorithm) pair. Required for
  // future hybrid schemes where pubkey byte-length is ambiguous.
  const algorithm = input.algorithm == null ? SIGNATURE_ALGORITHM_DEFAULT : input.algorithm;
  if (!SIGNATURE_ALGORITHM_VALUES.has(algorithm)) {
    throw schemaError(
      400,
      `algorithm must be one of ${[...SIGNATURE_ALGORITHM_VALUES].join(", ")}`,
      "algorithm_invalid",
    );
  }

  // org_type describes an organization, so it is meaningless on a person and
  // rejected there rather than silently dropped. Public registry data, unlike
  // the registration number, which stays hashed into dedup_hash.
  const orgType = input.org_type == null ? undefined : input.org_type;
  if (orgType !== undefined && tipIdType !== TIP_ID_TYPES.ORGANIZATION) {
    throw schemaError(400, "org_type is only valid for organizations", "org_field_on_person");
  }
  if (orgType !== undefined && (typeof orgType !== "string" || !/^[a-z0-9-]{2,64}$/.test(orgType))) {
    throw schemaError(400, "org_type must be 2-64 chars, lowercase letters, digits or hyphens", "org_type_invalid");
  }

  // A lab_issued org's dedup hash rests on a VP-issued ID, not a registry
  // number. Registration attests only lab_issued; absent means registry.
  const orgIdBasis = input.org_id_basis == null ? undefined : input.org_id_basis;
  if (orgIdBasis !== undefined && tipIdType !== TIP_ID_TYPES.ORGANIZATION) {
    throw schemaError(400, "org_id_basis is only valid for organizations", "org_field_on_person");
  }
  if (orgIdBasis !== undefined && orgIdBasis !== ORG_ID_BASIS.LAB_ISSUED) {
    throw schemaError(400, `org_id_basis must be "${ORG_ID_BASIS.LAB_ISSUED}" when present`, "org_id_basis_invalid");
  }

  // biometric_commit: optional VP-attested face-template commitment (SHAKE-256
  // hex digest computed by the VP over the off-DAG embedding + model + landmarks).
  // The node treats it as an opaque hex string — it never recomputes it. When
  // present it must be 64-char lowercase hex; absent/null strips out (strip-rule)
  // so identities without a biometric sign byte-identically to before this field.
  const biometricCommit = input.biometric_commit;
  if (biometricCommit != null
    && (typeof biometricCommit !== "string" || !/^[0-9a-f]{64}$/.test(biometricCommit))) {
    throw schemaError(400, "biometric_commit must be a 64-char lowercase hex string", "biometric_commit_invalid");
  }

  const normalised = {
    algorithm,
    biometric_commit: biometricCommit,
    dedup_hash: input.dedup_hash,
    public_key: input.public_key,
    // buildSigningPayload runs on BOTH the API and verifyTx paths, so bounding
    // here is what stops a gossiped tx carrying an overlong region.
    region: _boundedRegion(input.region),
    tip_id_type: tipIdType,
    verification_tier: verificationTier,
    vp_id: input.vp_id,
    zk_proof: input.zk_proof,
    creator_name: input.creator_name,
    org_type: orgType,
    org_id_basis: orgIdBasis,
  };
  return buildSignedPayload(normalised, {
    required: [
      "algorithm", "dedup_hash", "public_key", "region",
      "tip_id_type", "verification_tier", "vp_id", "zk_proof",
    ],
    optional: ["biometric_commit", "creator_name", "org_type", "org_id_basis"],
  });
}

/**
 * Sign helper — VP signs the canonical payload with their private key.
 */
function sign(payload, vpPrivateKeyHex, opts) {
  return signPayload(payload, vpPrivateKeyHex, opts);
}

/**
 * Pure signature verifier — given a canonical payload, signature, and
 * VP public key, returns boolean. Doesn't do any DAG lookup or
 * schema-shape validation; that's the caller's job (or use verifyTx
 * for the full server-side entry).
 */
function verifySignature(payload, signatureHex, publicKeyHex) {
  return verifyPayload(payload, signatureHex, publicKeyHex);
}

/**
 * State-level verification at consensus replay. GH #51: the VP
 * signature is verified by the unified dispatcher
 * (`schemas/_common.verifyTxSignature`) against `tx.signature`. This
 * function only enforces the state-machine invariants the dispatcher
 * doesn't know about (VP existence + active on DAG, canonical payload
 * shape).
 *
 * Returns { ok: true } on success, or
 * { ok: false, status, error, code } on any failure.
 */
function verifyTx(tx, dag) {
  const d = tx.data || {};

  if (!d.vp_id) {
    return { ok: false, status: 400, error: "vp_id missing", code: "vp_id_missing" };
  }

  try {
    resolveVP(d.vp_id, dag);
    // Rebuild + validate canonical payload shape — schemaError surfaces
    // any missing required field. The dispatcher does this implicitly
    // via bodyMessageHex when verifying, but doing it here keeps the
    // state-check error codes precise for the API path.
    buildSigningPayload(d);
  } catch (err) {
    if (err && err.status) return { ok: false, status: err.status, error: err.error, code: err.code };
    throw err;
  }

  return { ok: true };
}

module.exports = {
  TX_TYPE,
  TIP_ID_TYPES,
  TIP_ID_TYPE_VALUES,
  VERIFICATION_TIERS,
  validateRequest,
  checkActivationRules,
  isCanonicalDedupHash,
  resolveVP,
  buildSigningPayload,
  sign,
  verifySignature,
  verifyTx,
  // GH #51 — unified signature contract (consumed by verifyTxSignature
  // in schemas/_common.js + commit-handler dispatch)
  SIGNATURE_SCOPE: SIGNATURE_SCOPE_VALUE,
  SIGNED_BY,
  // Re-export for tests / debug:
  canonicalJson,
};
