/**
 * Check the golden vectors with TIP's own primitives (shared/crypto.js and
 * shared/merkle.js), independently of the Python code that wrote them.
 *
 *   npm install                       # at the repository root, once
 *   node examples/agentic-provenance/verify_vectors.js
 *
 * Exit code 0 when every check passes.
 *
 * License: TIPCL-1.0 (see LICENSE.txt at the repository root).
 */

"use strict";

const fs = require("fs");
const path = require("path");

const repoRoot = path.resolve(__dirname, "..", "..");
const tip = require(path.join(repoRoot, "shared", "crypto"));
const merkle = require(path.join(repoRoot, "shared", "merkle"));

async function main() {
  await tip.initCrypto();
  const file = process.argv[2] || path.join(__dirname, "vectors", "agent-records-v1.json");
  const v = JSON.parse(fs.readFileSync(file, "utf8"));
  const checks = [];

  for (const c of v.canonical_cases) {
    checks.push([`canonical form: ${c.name}`, tip.canonicalJson(c.value) === c.canonical]);
  }
  for (const r of v.records) {
    const canonical = tip.canonicalJson(r.record.body);
    const digest = tip.shake256(canonical);
    checks.push([`${r.name}: same canonical bytes`, canonical === r.canonical]);
    checks.push([`${r.name}: same digest and record id`, digest === r.digest && digest === r.record_id]);
    checks.push([`${r.name}: signature verifies`,
      tip.mldsaVerify(digest, r.record.sig, r.record.body[r.key_field])]);
  }
  for (const m of v.merkle) {
    checks.push([`merkle: ${m.name}`, merkle.verifyProof(m.leaf, m.proof, m.root)]);
  }
  for (const n of v.negative) {
    let ok;
    try {
      ok = n.record.body.sig_alg === "ML-DSA-65" && n.record.body.hash_alg === "SHAKE-256" &&
        tip.mldsaVerify(tip.shake256(tip.canonicalJson(n.record.body)), n.record.sig, n.record.body[n.key_field]);
    } catch (e) {
      ok = false;
    }
    checks.push([`refused: ${n.name}`, ok === false]);
  }

  let failed = 0;
  for (const [label, ok] of checks) {
    console.log(`${ok ? "PASS" : "FAIL"}  ${label}`);
    if (!ok) failed += 1;
  }
  console.log(`${checks.length - failed} of ${checks.length} checks passed`);
  process.exit(failed ? 1 : 0);
}

main().catch((e) => { console.error(e); process.exit(2); });
