/**
 * Check the committed consent vectors with TIP's own primitives only
 * (shared/crypto.js). It does not use consent.js, so it is a second,
 * independent reading of the record format in SPEC.md.
 *
 *   npm install                                   # at the repository root, once
 *   node examples/consent-provenance/verify_vectors.js
 *
 * Exit code 0 when every check passes.
 *
 * License: TIPCL-1.0 (see LICENSE.txt at the repository root).
 */

"use strict";

const fs = require("fs");
const path = require("path");

const ROOT = path.resolve(__dirname, "..", "..");
const tip = require(path.join(ROOT, "shared", "crypto"));

async function main() {
  await tip.initCrypto();
  const file = process.argv[2] || path.join(__dirname, "vectors", "consent-records-v1.json");
  const vectors = JSON.parse(fs.readFileSync(file, "utf8"));
  const subjectKey = vectors.keys.subject.public_key;

  const checks = [];
  checks.push(["subject TIP-ID is derived from the subject key (generateTIPID)",
    tip.generateTIPID("US", subjectKey) === vectors.keys.subject.tip_id]);

  for (const c of vectors.cases) {
    const canonical = tip.canonicalJson(c.record.body);
    const id = tip.shake256(canonical);
    checks.push([`${c.name}: canonical JSON of the body matches`, canonical === c.canonical_body]);
    checks.push([`${c.name}: record id is SHAKE-256 of the canonical body`, id === c.record_id]);
    checks.push([`${c.name}: anchor content hash is SHAKE-256 of the normalised record id`,
      tip.shake256(tip.tipNormalize(id)) === c.anchor_content_hash]);
    let signed = false;
    try { signed = tip.mldsaVerify(id, c.record.sig, subjectKey) === true; } catch { signed = false; }
    checks.push([`${c.name}: signature by the subject key is ${c.expect.signed_by_subject ? "valid" : "refused"}`,
      signed === c.expect.signed_by_subject]);
  }

  let failed = 0;
  for (const [label, ok] of checks) {
    console.log(`${ok ? "PASS" : "FAIL"}  ${label}`);
    if (!ok) failed += 1;
  }
  console.log(`\n${checks.length - failed}/${checks.length} checks passed`);
  process.exit(failed ? 1 : 0);
}

main().catch((err) => { console.error(err); process.exit(2); });
