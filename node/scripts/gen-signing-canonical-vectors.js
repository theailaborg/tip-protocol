/**
 * @file scripts/gen-signing-canonical-vectors.js
 * @description Regenerate the golden canonical signed-payload vectors consumed
 * by tests/signing-canonical-vectors.test.js.
 *
 * The CASES below are the source of truth for WHICH (tx_type, sample data) pairs
 * are frozen. Running this script recomputes the canonical bytes from the live
 * recipes and rewrites the fixture. Only run it to (re)freeze after an APPROVED
 * recipe change, then review the JSON diff: a change to the canonical bytes of
 * an EXISTING case is a break in historical-signature verification and must be
 * deliberate (additive field, or a new tx_type), never an accident.
 *
 *   node node/scripts/gen-signing-canonical-vectors.js
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const fs = require("fs");
const path = require("path");

const { canonicalJson } = require(path.resolve(__dirname, "../../shared/crypto"));
const { TX_TYPES } = require(path.resolve(__dirname, "../../shared/constants"));
const { TX_SIGNATURE_REGISTRY } = require(path.resolve(__dirname, "../src/schemas/_registry"));
const { SCHEMA_FOR_TX_TYPE } = require(path.resolve(__dirname, "../src/schemas/_schema-map"));

const FIXTURE = path.resolve(__dirname, "../tests/fixtures/signing-canonical-vectors.json");

// REGISTER_CONTENT's optional parent_url pair pins the strip rule for the one
// signed recipe that predates it: the required_only bytes must stay identical.
const REGISTER_CONTENT_BASE = {
  signer_tip_id: "tip://id/US-author",
  origin_code: "OH",
  content_hash: "a".repeat(64),
  attribution_mode: "self",
  extras: {},
  registered_urls: ["https://example.com/post/"],
  authors: [{ key_mode: "attribution", role: "byline", signed: false, tip_id: "tip://id/US-author", tip_id_type: "personal" }],
};

// REGISTER_IDENTITY predates org_id_basis; the first three cases are byte-identical
// to the recipe before it was added (checked against main when they were frozen).
const REGISTER_IDENTITY_BASE = {
  public_key: "pubkey-hex", dedup_hash: "123456789", vp_id: "tip://vp/appr", region: "US",
  zk_proof: { pi_a: ["1"], pi_b: [["1"]], pi_c: ["1"], protocol: "groth16" },
};
const REGISTER_IDENTITY_ORG = {
  ...REGISTER_IDENTITY_BASE, tip_id_type: "organization", creator_name: "Example Org LLC", org_type: "llc",
};

// [tx_type key in TX_TYPES, case label, sample data].
// required_only / with_optional pairs pin the strip rule (absent optional must
// not appear in the bytes; present optional must).
const CASES = [
  ["REGISTER_IDENTITY", "required_only", REGISTER_IDENTITY_BASE],
  ["REGISTER_IDENTITY", "with_biometric", { ...REGISTER_IDENTITY_BASE, biometric_commit: "a".repeat(64), creator_name: "Jane Doe" }],
  ["REGISTER_IDENTITY", "org_registry", REGISTER_IDENTITY_ORG],
  ["REGISTER_IDENTITY", "org_lab_issued", { ...REGISTER_IDENTITY_ORG, org_id_basis: "lab_issued" }],
  ["ORG_REGISTRY_ATTACHED", "base", {
    tip_id: "tip://id/US-org", dedup_hash: "987654321", vp_id: "tip://vp/appr",
    zk_proof: { pi_a: ["1"], pi_b: [["1"]], pi_c: ["1"], protocol: "groth16" },
  }],
  ["CONTENT_VERIFIED", "base", { verifier_tip_id: "tip://id/US-verif", ctid: "ctid-deadbeef", verdict: "OH" }],
  ["UPDATE_ORIGIN", "base", { author_tip_id: "tip://id/US-author", ctid: "ctid-deadbeef", new_origin_code: "AA" }],
  ["UPDATE_REGISTERED_URLS", "base", { author_tip_id: "tip://id/US-author", ctid: "ctid-deadbeef", registered_urls: ["https://example.com/a/", "https://example.com/b/"] }],
  ["CONTENT_RETRACTED", "base", { author_tip_id: "tip://id/US-author", ctid: "ctid-deadbeef" }],
  ["JURY_VOTE_COMMIT", "base", { juror_tip_id: "tip://id/US-juror", commitment: "commit-hash", ctid: "ctid-deadbeef", is_appeal: false }],
  ["JURY_VOTE_REVEAL", "required_only", { juror_tip_id: "tip://id/US-juror", vote: "MATCH", salt: "salt-1", ctid: "ctid-deadbeef", is_appeal: false }],
  ["JURY_VOTE_REVEAL", "with_optional", { juror_tip_id: "tip://id/US-juror", vote: "MISMATCH", salt: "salt-1", ctid: "ctid-deadbeef", is_appeal: false, confirmed_origin: "AG" }],
  ["CONTENT_DISPUTED", "required_only", { disputer_tip_id: "tip://id/US-disp", reason: "mislabel", ctid: "ctid-deadbeef" }],
  ["CONTENT_DISPUTED", "with_optional", { disputer_tip_id: "tip://id/US-disp", reason: "mislabel", ctid: "ctid-deadbeef", claimed_origin: "MX", evidence_hash: "ev-hash" }],
  ["APPEAL_FILED", "user", { appellant_tip_id: "tip://id/US-appel", ctid: "ctid-deadbeef" }],
  ["REVOKE_VOLUNTARY", "required_only", { tx_type: "REVOKE_VOLUNTARY", tip_id: "tip://id/US-x", issuing_vp_id: "tip://vp/iss" }],
  ["REVOKE_VOLUNTARY", "with_optional", { tx_type: "REVOKE_VOLUNTARY", tip_id: "tip://id/US-x", issuing_vp_id: "tip://vp/iss", reason_code: "voluntary", evidence_hash: "ev-hash" }],
  ["REVOKE_DEVICE", "base", { tx_type: "REVOKE_DEVICE", tip_id: "tip://id/US-x", issuing_vp_id: "tip://vp/iss" }],
  ["REVOKE_VP", "base", { tx_type: "REVOKE_VP", tip_id: "tip://id/US-x", issuing_vp_id: "tip://vp/iss" }],
  ["REVOKE_DECEASED", "base", { tx_type: "REVOKE_DECEASED", tip_id: "tip://id/US-x", issuing_vp_id: "tip://vp/iss" }],
  ["VP_REGISTERED", "algo_default", { name: "VP1", jurisdiction: "US", jurisdiction_tier: 1, public_key: "pubkey-hex", approving_vp_id: "tip://vp/appr" }],
  ["NODE_REGISTERED", "no_endpoint", { name: "N1", public_key: "pubkey-hex", approving_vp_id: "tip://vp/appr" }],
  ["NODE_REGISTERED", "with_endpoint", { name: "N1", public_key: "pubkey-hex", approving_vp_id: "tip://vp/appr", api_endpoint: "https://n1.example.com" }],
  ["UNBIND_DOMAIN", "base", { domain: "example.com", node_id: "tip://node/n1", reason: "revoked", revoked_at: 1767225600000 }],
  ["REGISTER_CONTENT", "required_only", REGISTER_CONTENT_BASE],
  ["REGISTER_CONTENT", "with_parent_url", { ...REGISTER_CONTENT_BASE, parent_url: "https://example.com/parent-post/" }],
  ["REGISTER_CONTENT", "with_extra_roles", {
    ...REGISTER_CONTENT_BASE,
    signer_tip_id: "tip://id/GB-org",
    attribution_mode: "employed",
    authors: [{ key_mode: "attribution", role: "author", extra_roles: ["editor", "reviewer"], signed: false, tip_id: "tip://id/IN-member", tip_id_type: "personal" }],
  }],
  ["ORG_MEMBER_INVITED", "base", { org_tip_id: "tip://id/GB-org", member_tip_id: "tip://id/IN-member", role: "author", invited_at: 1767225600000 }],
  ["ORG_MEMBER_INVITE_CANCELLED", "base", { org_tip_id: "tip://id/GB-org", member_tip_id: "tip://id/IN-member", invite_tx_id: "invite-deadbeef", claimed_at: 1767225600000, signer_tip_id: "tip://id/IN-member" }],
  ["ORG_MEMBER_ADDED", "base", { org_tip_id: "tip://id/GB-org", member_tip_id: "tip://id/IN-member", invite_tx_id: "invite-deadbeef", accepted_at: 1767225600000 }],
  ["ORG_MEMBER_REMOVED", "base", { org_tip_id: "tip://id/GB-org", member_tip_id: "tip://id/IN-member", add_tx_id: "add-deadbeef", claimed_at: 1767225600000, signer_tip_id: "tip://id/GB-org" }],
  ["SITE_SNAPSHOT", "base", {
    domain: "example.com", seq: 2, prev_snapshot_tx: "1".repeat(64), root: "a".repeat(64), page_count: 30,
    template_hash: "b".repeat(64), profile: "cf-web-1", wacz_hash: "c".repeat(64), pack_hash: "d".repeat(64),
    ai_signals_hash: "e".repeat(64), captured_at: 1767225600000, signer_tip_id: "tip://id/US-owner",
  }],
  ["SITE_SNAPSHOT", "first", {
    domain: "example.com", seq: 1, prev_snapshot_tx: null, root: "a".repeat(64), page_count: 30,
    template_hash: "b".repeat(64), profile: "cf-web-1", wacz_hash: "c".repeat(64), pack_hash: "d".repeat(64),
    ai_signals_hash: "e".repeat(64), captured_at: 1767225600000, signer_tip_id: "tip://id/US-owner",
  }],
  ["SITE_SNAPSHOT", "private", {
    domain: "example.com", seq: 2, prev_snapshot_tx: "1".repeat(64), root: "a".repeat(64), page_count: 30,
    template_hash: "b".repeat(64), profile: "cf-web-1", wacz_hash: "c".repeat(64), pack_hash: "d".repeat(64),
    ai_signals_hash: "e".repeat(64), captured_at: 1767225600000, signer_tip_id: "tip://id/US-owner", visibility: "private",
  }],
  ["SITE_SNAPSHOT", "pages_only", {
    domain: "example.com", seq: 2, prev_snapshot_tx: "1".repeat(64), root: "a".repeat(64), page_count: 30,
    template_hash: "b".repeat(64), profile: "cf-web-2", pack_hash: "d".repeat(64),
    captured_at: 1767225600000, signer_tip_id: "tip://id/US-owner",
  }],
  ["SITE_SNAPSHOT", "origin", {
    domain: "example.com", seq: 2, prev_snapshot_tx: "1".repeat(64), root: "a".repeat(64), page_count: 30,
    template_hash: "b".repeat(64), profile: "cf-web-2", pack_hash: "d".repeat(64),
    captured_at: 1767225600000, signer_tip_id: "tip://id/US-owner", origin_code: "OH",
  }],
  ["ORG_MEMBER_ROLES_CHANGED", "base", { org_tip_id: "tip://id/GB-org", member_tip_id: "tip://id/IN-member", add_tx_id: "add-deadbeef", role: "editor", changed_at: 1767225600000 }],
  ["ORG_MEMBER_ROLES_CHANGED", "with_extra_roles", { org_tip_id: "tip://id/GB-org", member_tip_id: "tip://id/IN-member", add_tx_id: "add-deadbeef", role: "editor", extra_roles: ["reviewer", "correspondent"], changed_at: 1767225600000 }],
];

function buildCanonical(txType, data) {
  const entry = SCHEMA_FOR_TX_TYPE[txType] || TX_SIGNATURE_REGISTRY[txType];
  if (!entry) throw new Error(`no signing contract for ${txType}`);
  const contract = typeof entry.getSignatureContract === "function"
    ? entry.getSignatureContract({ tx_type: txType, data })
    : entry;
  return canonicalJson(contract.buildSigningPayload(data));
}

function main() {
  const out = {};
  for (const [typeKey, label, data] of CASES) {
    const txType = TX_TYPES[typeKey];
    if (!txType) throw new Error(`unknown TX_TYPES key: ${typeKey}`);
    out[`${typeKey}:${label}`] = { tx_type: txType, data, canonical: buildCanonical(txType, data) };
  }
  fs.writeFileSync(FIXTURE, JSON.stringify(out, null, 2) + "\n");
  process.stdout.write(`wrote ${Object.keys(out).length} vectors to ${path.relative(process.cwd(), FIXTURE)}\n`);
}

main();
