/**
 * Check the interim-profile vectors (vectors/interim-v1.json) with TIP's own
 * shared/crypto.js and the @noble libraries TIP uses, independently of the
 * Python code that wrote them. Every TIP for AI Agents 1.11 record this
 * example produces is covered, plus RFC 9162 proofs with SHAKE-256.
 *
 *   npm install                       # at the repository root, once
 *   node examples/agentic-provenance/verify_interim_vectors.js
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
const { shake256 } = require(path.join(repoRoot, "node_modules", "@noble", "hashes", "sha3.js"));

const H = (...parts) => Buffer.from(shake256(Buffer.concat(parts.map((p) => Buffer.from(p))), { dkLen: 32 }));
const hx = (b) => Buffer.from(b).toString("hex");
const bx = (h) => Buffer.from(h, "hex");
const crypto = require("crypto");
const unb64u = (t) => Buffer.from(t.replace(/-/g, "+").replace(/_/g, "/"), "base64");
const b64u = (b) => Buffer.from(b).toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

// Item 18: an EC2 P-256 COSE key, as the device record carries it, to a
// Node.js public key. Only the five entries of an ES256 key are accepted.
function coseToKey(coseHex) {
  const b = bx(coseHex);
  if (b[0] !== 0xa5) throw new Error("not a five-entry CBOR map");
  let i = 1;
  const item = () => {
    const head = b[i++], major = head >> 5, info = head & 0x1f;
    let val = info;
    if (info === 24) val = b[i++];
    else if (info > 24) throw new Error("unsupported length");
    if (major === 0) return val;
    if (major === 1) return -1 - val;
    if (major === 2) { const out = b.subarray(i, i + val); i += val; return out; }
    throw new Error("unsupported item");
  };
  const m = new Map();
  for (let n = 0; n < 5; n++) { const k = item(); m.set(k, item()); }
  if (i !== b.length || m.get(1) !== 2 || m.get(3) !== -7 || m.get(-1) !== 1) throw new Error("not ES256 P-256");
  return crypto.createPublicKey({ key: { kty: "EC", crv: "P-256", x: b64u(m.get(-2)), y: b64u(m.get(-3)) }, format: "jwk" });
}

// A WebAuthn assertion: type, challenge, origin, rpIdHash, UP and UV set,
// BE clear, and the ES256 signature over authenticatorData || SHA-256(clientDataJSON).
function assertionOk(a, challengeHex, rpId, origins, coseHex) {
  try {
    const auth = unb64u(a.authenticator_data), clientRaw = unb64u(a.client_data_json);
    const client = JSON.parse(clientRaw.toString("utf8"));
    const signed = Buffer.concat([auth, crypto.createHash("sha256").update(clientRaw).digest()]);
    return client.type === "webauthn.get" && client.challenge === b64u(bx(challengeHex))
      && origins.includes(client.origin)
      && auth.subarray(0, 32).equals(crypto.createHash("sha256").update(rpId).digest())
      && (auth[32] & 0x01) !== 0 && (auth[32] & 0x04) !== 0 && (auth[32] & 0x08) === 0
      && crypto.verify("sha256", signed, coseToKey(coseHex), unb64u(a.signature));
  } catch (e) { return false; }
}
const leafHash = (d) => H([0x00], d);
const nodeHash = (l, r) => H([0x01], l, r);

function mth(leaves) {
  if (leaves.length === 0) return H([]);
  if (leaves.length === 1) return leafHash(leaves[0]);
  let k = 1;
  while (k << 1 < leaves.length) k <<= 1;
  return nodeHash(mth(leaves.slice(0, k)), mth(leaves.slice(k)));
}

function verifyInclusion(leaf, index, size, proof, root) {
  let fn = index, sn = size - 1, r = leafHash(leaf);
  for (const p of proof) {
    if (sn === 0) return false;
    if ((fn & 1) || fn === sn) {
      r = nodeHash(p, r);
      if (!(fn & 1)) while (fn && !(fn & 1)) { fn >>= 1; sn >>= 1; }
    } else r = nodeHash(r, p);
    fn >>= 1; sn >>= 1;
  }
  return sn === 0 && hx(r) === hx(root);
}

function verifyConsistency(m, n, oldRoot, newRoot, proof) {
  if (m === n) return proof.length === 0 && hx(oldRoot) === hx(newRoot);
  if ((m & (m - 1)) === 0) proof = [oldRoot, ...proof];
  let fn = m - 1, sn = n - 1;
  while (fn & 1) { fn >>= 1; sn >>= 1; }
  let fr = proof[0], sr = proof[0];
  for (const c of proof.slice(1)) {
    if (sn === 0) return false;
    if ((fn & 1) || fn === sn) {
      fr = nodeHash(c, fr); sr = nodeHash(c, sr);
      if (!(fn & 1)) while (fn && !(fn & 1)) { fn >>= 1; sn >>= 1; }
    } else sr = nodeHash(sr, c);
    fn >>= 1; sn >>= 1;
  }
  return sn === 0 && hx(fr) === hx(oldRoot) && hx(sr) === hx(newRoot);
}

async function main() {
  await tip.initCrypto();
  const { ml_dsa65 } = await import("@noble/post-quantum/ml-dsa.js");
  const file = process.argv[2] || path.join(__dirname, "vectors", "interim-v1.json");
  const v = JSON.parse(fs.readFileSync(file, "utf8"));
  const checks = [];
  const digestOf = (body) => tip.shake256(tip.canonicalJson(body));
  const sigOk = (body, sig, key) => tip.mldsaVerify(digestOf(body), sig, key);
  const deviceBytes = (body) => Buffer.from(tip.canonicalJson(body), "utf8");
  const deviceOk = (body, sig, key, ctx) => {
    try {
      return ml_dsa65.verify(bx(sig), deviceBytes(body), bx(key), ctx ? { context: Buffer.from(ctx) } : {});
    } catch (e) { return false; }
  };
  const ctxOk = (body, sig, key, ctx) => {
    try {
      return ml_dsa65.verify(bx(sig), Buffer.from(digestOf(body)), bx(key), { context: Buffer.from(ctx) });
    } catch (e) { return false; }
  };

  const seen = new Set();
  for (const r of v.records) {
    const o = r.object, b = o.body;
    seen.add(b.typ);
    if (r.kind === "device_first" || r.kind === "device_later") {
      // Item 18 (1.12): the record's canonical bytes are the body's; the
      // endorsement sits beside it. Its digest is what the owner registers.
      checks.push([`${r.name}: digest is SHAKE-256 of the body's canonical bytes`, digestOf(b) === r.digest]);
      checks.push([`${r.name}: class is separate_device or roaming`, ["separate_device", "roaming"].includes(b.class)]);
      checks.push([`${r.name}: at most one year`, b.expires - b.not_before <= 365 * 24 * 3600 * 1000]);
      let keyOk = true;
      try { coseToKey(b.public_key); } catch (e) { keyOk = false; }
      checks.push([`${r.name}: public_key is an ES256 COSE key`, keyOk]);
    }
    if (r.kind === "device_first") {
      checks.push([`${r.name}: endorsed_by is verified`, b.endorsed_by === "verified" && Number.isInteger(b.verified_at)]);
      checks.push([`${r.name}: names the provider key`, b.vp.key_thumbprint === tip.shake256(bx(r.public_key))]);
      checks.push([`${r.name}: provider signature verifies with context ${r.context}`,
        deviceOk(b, o.endorsement.vp_signature, r.public_key, r.context)]);
      checks.push([`${r.name}: and not without it`, !deviceOk(b, o.endorsement.vp_signature, r.public_key, null)]);
    }
    if (r.kind === "device_later") {
      checks.push([`${r.name}: endorsed_by names the endorsing record's digest`,
        b.endorsed_by.digest === digestOf(r.endorser)]);
      checks.push([`${r.name}: the endorsing device's assertion over the new body's digest verifies`,
        assertionOk(o.endorsement.webauthn, digestOf(b), r.endorser.rp_id, r.origins, r.endorser.public_key)]);
      checks.push([`${r.name}: from the endorsing credential`, o.endorsement.webauthn.credential_id === r.endorser.credential_id]);
    }
    if (r.kind === "device_first" || r.kind === "device_later") continue;
    checks.push([`${r.name}: labels are ML-DSA-65 and SHAKE-256`, b.sig_alg === "ML-DSA-65" && b.hash_alg === "SHAKE-256"]);
    if (r.kind === "signed_by_key") checks.push([`${r.name}: signature verifies`, sigOk(b, o.sig, r.public_key)]);
    if (r.kind === "signed_by_field") checks.push([`${r.name}: signature verifies`, sigOk(b, o.sig, b[r.key_field])]);
    if (r.kind === "signed_with_context") {
      checks.push([`${r.name}: signature verifies with context ${r.context}`, ctxOk(b, o.sig, r.public_key, r.context)]);
      checks.push([`${r.name}: and not without it`, !sigOk(b, o.sig, r.public_key)]);
    }
    if (r.kind === "two_signatures") {
      checks.push([`${r.name}: ${r.first[0]} verifies`, sigOk(b, o[r.first[0]], r.first[1])]);
      checks.push([`${r.name}: ${r.second[0]} verifies`, sigOk(b, o[r.second[0]], r.second[1])]);
      checks.push([`${r.name}: digest registered on TIP`, digestOf(b) === r.digest]);
      const key = b.agent_key || b.public_key;
      checks.push([`${r.name}: key_thumbprint`, b.key_thumbprint === tip.shake256(bx(key))]);
      checks.push([`${r.name}: at most 30 days`, b.expires - b.not_before <= 30 * 24 * 3600 * 1000]);
    }
    if (r.audience_origin) {
      checks.push([`${r.name}: salted audience names the origin`,
        b.audiences.some((a) => a.digest === tip.shake256(a.salt + r.audience_origin))]);
    }
    if (r.notice) checks.push([`${r.name}: names the notice digest`, b.notice === r.notice]);
    if (r.prev) checks.push([`${r.name}: links the previous seal`, b.prev === r.prev]);
    if (r.request) checks.push([`${r.name}: names the run request digest`, b.request_digest === r.request]);
    if (b.typ === "tip-seal/1") {
      checks.push([`${r.name}: receipt_key_id is the key thumbprint`, b.receipt_key_id === tip.shake256(bx(b.receipt_key))]);
    }
    if (r.consistency) {
      const first = v.records.find((x) => x.name === "tip-seal/1 first").object.body;
      checks.push([`${r.name}: extends the first seal (RFC 9162 consistency)`,
        verifyConsistency(first.size, b.size, bx(first.root), bx(b.root), r.consistency.map(bx))]);
    }
  }
  for (const typ of ["tip-stop/1", "tip-stop-ack/1", "tip-seal/1", "tip-live/1", "tip-interim-agent/1",
    "tip-interim-key/1", "tip-challenge/1", "tip-run-request/1", "tip-run-admission/1",
    "tip-run-event/1", "tip-run-stop/1", "tip-run-stop-ack/1", "tip-interim-device/1"]) {
    checks.push([`covered: ${typ}`, seen.has(typ)]);
  }

  const p = v.rfc9162, leaves = p.leaves.map(bx);
  for (let n = 1; n <= p.size; n++) {
    checks.push([`rfc9162: root of size ${n}`, hx(mth(leaves.slice(0, n))) === p.roots[String(n)]]);
  }
  p.inclusion.forEach((proof, i) => {
    checks.push([`rfc9162: inclusion of leaf ${i}`, verifyInclusion(leaves[i], i, p.size, proof.map(bx), bx(p.root))]);
  });
  for (const [m, proof] of Object.entries(p.consistency)) {
    checks.push([`rfc9162: consistency ${m} -> ${p.size}`,
      verifyConsistency(Number(m), p.size, bx(p.roots[m]), bx(p.root), proof.map(bx))]);
  }

  for (const n of v.negative) {
    const o = n.object;
    let ok;
    if (n.device_context) ok = deviceOk(o.body, o.endorsement.vp_signature, n.public_key, n.device_context);
    else if (n.context) ok = ctxOk(o.body, o.sig, n.public_key, n.context);
    else if (n.field) ok = sigOk(o.body, o[n.field], n.public_key);
    else ok = sigOk(o.body, o.sig, n.public_key);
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

main().catch((e) => { console.error(e); process.exit(1); });
