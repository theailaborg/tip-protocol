/**
 * @file @tip-protocol/node/src/schemas/org-registry-attached.js
 * @description Canonical schema for `ORG_REGISTRY_ATTACHED`: a lab_issued
 * organization has received its real registry number. The new dedup hash
 * (built from that number) is attached to the SAME TIP-ID and the org's
 * org_id_basis becomes "registry". The Lab-issued hash stays reserved.
 *
 * Signed by the VP that registered the organization (it holds the org's Lab
 * ID record and now vouches for the registry number) and cosigned by the
 * organization over the same body, since it is a claim about the org.
 *
 * Signed canonical payload (4 fields, alphabetical):
 *   dedup_hash  string  Poseidon(registry number, incorporation date, country), decimal
 *   tip_id      string  tip://id/... the lab_issued organization
 *   vp_id       string  tip://vp/... the VP that registered the organization
 *   zk_proof    object  Groth16 proof for dedup_hash (verified at API ingress only)
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const {
  signPayload, verifyPayload, schemaError, canonicalJson, verifyCosignatures,
} = require("./_common");
const {
  TX_TYPES, SIGNATURE_SCOPE, SIGNED_BY_KIND, TIP_ID_TYPES, ORG_ID_BASIS, LAB_ISSUED_ORGS,
} = require("../../../shared/constants");
const { nowMs } = require("../../../shared/time");
const { resolveVP } = require("./register-identity");

const TX_TYPE = TX_TYPES.ORG_REGISTRY_ATTACHED;
const SIGNATURE_SCOPE_VALUE = SIGNATURE_SCOPE.BODY;
const SIGNED_BY = SIGNED_BY_KIND.VP;

// A Poseidon output is a BN254 field element: at most 78 decimal digits.
const DEDUP_HASH_RE = /^[0-9]{1,78}$/;

function fail(status, error, code) {
  return { ok: false, status, error, code };
}

/** Same activation as lab_issued registration; `opts` overrides the constant. */
function checkOpen(atMs, opts = {}) {
  const opensAt = Number.isFinite(opts.labIssuedOrgsActivationMs)
    ? opts.labIssuedOrgsActivationMs : LAB_ISSUED_ORGS.ACTIVATION_MS;
  return atMs >= opensAt
    ? { ok: true }
    : fail(409, "Attaching a registry number is not accepted yet", "org_registry_attach_not_open");
}

/** State predicate shared by the API gate and consensus replay. */
function checkAttach(d, dag) {
  const org = dag.getIdentity(d.tip_id);
  if (!org) return fail(412, `Organization not registered on DAG: ${d.tip_id}`, "tip_id_not_found");
  if (org.tip_id_type !== TIP_ID_TYPES.ORGANIZATION) {
    return fail(400, `${d.tip_id} is not an organization`, "not_organization");
  }
  if (typeof dag.isRevoked === "function" && dag.isRevoked(d.tip_id)) {
    return fail(403, `Organization is revoked: ${d.tip_id}`, "tip_id_revoked");
  }
  if (org.org_id_basis !== ORG_ID_BASIS.LAB_ISSUED) {
    return fail(409, `${d.tip_id} is not a lab_issued organization`, "not_lab_issued");
  }
  if (org.vp_id !== d.vp_id) {
    return fail(403, `Only the VP that registered the organization (${org.vp_id}) can attach its registry number`, "vp_mismatch");
  }
  try {
    resolveVP(d.vp_id, dag);
  } catch (err) {
    if (err && err.status) return fail(err.status, err.error, err.code);
    throw err;
  }
  if (dag.hasDedupHash(d.dedup_hash)) {
    return fail(409, "This registry number is already registered", "dedup_hash_taken");
  }
  return { ok: true };
}

function buildSigningPayload(input) {
  if (!input || typeof input !== "object") {
    throw schemaError(400, "input must be an object", "input_invalid");
  }
  if (typeof input.tip_id !== "string" || !input.tip_id.startsWith("tip://id/")) {
    throw schemaError(400, "tip_id is required (tip://id/...)", "tip_id_required");
  }
  if (typeof input.dedup_hash !== "string" || !DEDUP_HASH_RE.test(input.dedup_hash)) {
    throw schemaError(400, "dedup_hash must be a decimal field element", "dedup_hash_invalid");
  }
  if (typeof input.vp_id !== "string" || !input.vp_id.startsWith("tip://vp/")) {
    throw schemaError(400, "vp_id is required (tip://vp/...)", "vp_id_required");
  }
  if (!input.zk_proof || typeof input.zk_proof !== "object" || Array.isArray(input.zk_proof)) {
    throw schemaError(400, "zk_proof is required (Groth16 proof object)", "zk_proof_required");
  }
  return {
    dedup_hash: input.dedup_hash,
    tip_id: input.tip_id,
    vp_id: input.vp_id,
    zk_proof: input.zk_proof,
  };
}

/** The organization cosigns the same body the VP signs. */
function getCosignatureContract(tx) {
  const d = (tx && tx.data) || {};
  if (!d.tip_id) return [];
  return [{ kind: SIGNED_BY_KIND.SUBJECT, ref: d.tip_id, body: buildSigningPayload(d) }];
}

/**
 * Request-envelope validator for POST /v1/identity/:tipId/registry.
 *
 * Body shape (snake_case):
 *   tip_id, dedup_hash, zk_proof, vp_id, vp_signature, org_signature   required
 *
 * deps: { dag, urlTipId?, now?, labIssuedOrgsActivationMs? }
 * The zk_proof is checked by the service (async), not here.
 */
function validateRequest(body, deps = {}) {
  if (!body || typeof body !== "object") {
    throw schemaError(400, "request body is required", "body_invalid");
  }
  if (deps.urlTipId !== undefined && body.tip_id !== deps.urlTipId) {
    throw schemaError(400, "URL tip_id does not match body.tip_id", "tip_id_mismatch");
  }
  for (const f of ["vp_signature", "org_signature"]) {
    if (typeof body[f] !== "string" || body[f].length === 0) {
      throw schemaError(400, `${f} is required`, `${f}_required`);
    }
  }
  const payload = buildSigningPayload(body);
  const open = checkOpen(Number.isFinite(deps.now) ? deps.now : nowMs(), deps);
  if (!open.ok) throw schemaError(open.status, open.error, open.code);
  if (!deps.dag) return;

  const r = checkAttach(body, deps.dag);
  if (!r.ok) throw schemaError(r.status, r.error, r.code);
  const vp = deps.dag.getVP(body.vp_id);
  if (!verifyPayload(payload, body.vp_signature, vp.public_key)) {
    throw schemaError(403, "VP signature verification failed", "signature_invalid");
  }
  const org = deps.dag.getIdentity(body.tip_id);
  if (!verifyPayload(payload, body.org_signature, org.public_key)) {
    throw schemaError(403, "Organization cosignature verification failed", "org_signature_invalid");
  }
}

function sign(payload, privateKeyHex, opts) {
  return signPayload(payload, privateKeyHex, opts);
}

function verifySignature(payload, signatureHex, publicKeyHex) {
  return verifyPayload(payload, signatureHex, publicKeyHex);
}

/** opts: { atMs, labIssuedOrgsActivationMs }. atMs must be the same on every node. */
function verifyTx(tx, dag, opts = {}) {
  const d = (tx && tx.data) || {};
  const open = checkOpen(Number.isFinite(opts.atMs) ? opts.atMs : tx.timestamp, opts);
  if (!open.ok) return open;
  try {
    buildSigningPayload(d);
  } catch (err) {
    if (err && err.status) return fail(err.status, err.error, err.code);
    throw err;
  }
  const r = checkAttach(d, dag);
  if (!r.ok) return r;
  const cosig = verifyCosignatures(tx, getCosignatureContract(tx), dag);
  return cosig.ok ? { ok: true } : fail(403, cosig.error, cosig.code);
}

module.exports = {
  TX_TYPE,
  validateRequest,
  buildSigningPayload,
  getCosignatureContract,
  checkAttach,
  checkOpen,
  sign,
  verifySignature,
  verifyTx,
  canonicalJson,
  SIGNATURE_SCOPE: SIGNATURE_SCOPE_VALUE,
  SIGNED_BY,
};
