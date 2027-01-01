// Test clients outside the node: a verification provider and people with their own keys. Test keys only. JSON lines in and out.
"use strict";
const path = require("path"), fs = require("fs"), crypto = require("crypto"), rl = require("readline");
const T = path.resolve(process.argv[2]), q = (p) => require(path.join(T, p));
q("shared/protocol-constants").init(q("node/src/genesis").getGenesisPayload().protocol_constants);
const { initCrypto, shake256, tipNormalize } = q("shared/crypto"), { generateDedupProof } = q("shared/zk");
const reg = q("node/src/schemas/register-identity"), rot = q("node/src/schemas/key-rotated"), con = q("node/src/schemas/content-register");
const { REVOKE_CONTRACT } = q("node/src/schemas/_registry"), { signPayload } = q("node/src/schemas/_common");
const dir = path.join(T, "genesis-data/backups"), vp = JSON.parse(fs.readFileSync(path.join(dir, fs.readdirSync(dir).find((f) => f.startsWith("tip-vp-")))));
(async () => {
  await initCrypto();
  const { ml_dsa65 } = await import(path.join(T, "node_modules/@noble/post-quantum/ml-dsa.js"));
  const hex = (b) => Buffer.from(b).toString("hex");
  const keys = (seed) => { const k = ml_dsa65.keygen(Buffer.from(seed, "hex")); return { pub: hex(k.publicKey), priv: hex(k.secretKey) }; };
  const ops = {
    async identity({ seed }) {
      const { dedup_hash, proof } = await generateDedupProof("TEST-" + crypto.randomBytes(8).toString("hex"), "1990-01-01", "IN");
      const f = { region: "IN", public_key: keys(seed).pub, dedup_hash, zk_proof: proof, verification_tier: "T1", vp_id: vp.vp_id, social_attested: false, tip_id_type: "personal" };
      return { ...f, vp_signature: reg.sign(reg.buildSigningPayload(f), vp.private_key) };
    },
    async rotation({ tip_id, seed, new_seed, effective_at }) {
      const o = keys(seed), f = { tip_id, algorithm: "ml-dsa-65", new_public_key: keys(new_seed).pub, old_key_fingerprint: shake256(o.pub).slice(0, 32), effective_at };
      return { ...f, signature: rot.sign(rot.buildSigningPayload(f), o.priv) };
    },
    async revocation({ tip_id }) {
      const f = { tx_type: "REVOKE_VOLUNTARY", tip_id, issuing_vp_id: vp.vp_id, reason_code: "user_request" };
      return { ...f, signature: signPayload(REVOKE_CONTRACT.buildSigningPayload(f), vp.private_key) };
    },
    async content({ tip_id, seed, content }) {
      const f = { origin_code: "AG", registered_urls: [], extras: {}, authors: [{ key_mode: "attribution", role: "byline", signed: false, tip_id, tip_id_type: "personal" }], signer_tip_id: tip_id, attribution_mode: "self" };
      return { ...f, cna_version: con.CURRENT_CNA_VERSION, content, content_type: "text", signature: con.sign(con.buildSigningPayload(f, shake256(tipNormalize(content))), keys(seed).priv) };
    },
  };
  console.log(JSON.stringify({ ready: true }));
  rl.createInterface({ input: process.stdin }).on("line", async (l) => {
    const m = JSON.parse(l);
    try { console.log(JSON.stringify({ ok: await ops[m.op](m) })); } catch (e) { console.log(JSON.stringify({ error: String((e && e.message) || e) })); }
  });
})();
