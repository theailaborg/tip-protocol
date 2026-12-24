// Makes the service keys for one vault deployment and writes each to its own file with
// owner-only permissions. Prints only PUBLIC keys. Never commit the files it writes.
//   node scripts/keygen.js --out /secure/dir audit log witness
import { writeFileSync, chmodSync, mkdirSync, existsSync } from "node:fs";
import { join } from "node:path";
import { sig, kem } from "../lib/pq.js";
import { b64 } from "../lib/util.js";

const outIdx = process.argv.indexOf("--out"); const out = outIdx > 0 ? process.argv[outIdx + 1] : null;
const kinds = process.argv.slice(2).filter((a, i, all) => a !== "--out" && all[i - 1] !== "--out");
if (!out || !kinds.length) { console.error("Usage: node scripts/keygen.js --out <dir> audit|log|witness|backup ..."); process.exit(1); }
mkdirSync(out, { recursive: true, mode: 0o700 });
const pub = {};
for (const k of kinds) {
  const f = join(out, `vault-${k}-key.json`);
  if (existsSync(f)) { console.error(`${f} exists; refusing to overwrite a key.`); process.exit(1); }
  let secret;
  if (k === "audit") { const s = sig.keygen(), m = kem.keygen(); secret = { sig_sk: b64(s.secretKey), sig_pub: b64(s.publicKey), kem_sk: b64(m.secretKey), kem_pub: b64(m.publicKey) }; pub.audit = { sig_pub: secret.sig_pub, kem_pub: secret.kem_pub }; }
  // The restore key for the audit service's backups: make it on your own computer, never on a server.
  else if (k === "backup") { const m = kem.keygen(); secret = { kem_sk: b64(m.secretKey), kem_pub: b64(m.publicKey) }; pub.backup = { kem_pub: secret.kem_pub }; }
  else if (k === "log" || k === "witness") { const s = sig.keygen(); secret = { sig_sk: b64(s.secretKey), sig_pub: b64(s.publicKey) }; pub[k] = { sig_pub: secret.sig_pub }; }
  else { console.error("unknown key kind " + k); process.exit(1); }
  writeFileSync(f, JSON.stringify(secret), { mode: 0o600 }); chmodSync(f, 0o600);
}
console.log(JSON.stringify({ public_keys: pub }, null, 1));
