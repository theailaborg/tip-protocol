// Starts a full local TIP Vault: five places (The AI Lab on two clouds in three regions,
// plus two partner organizations), the audit service, the key log and one witness.
// Used by the VP browser tests and for local trials. Never for production.
//   node scripts/local-stack.js --identity-file ./ids.json --base-port 7700
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createGateway } from "../server/gateway.js";
import { createCoordinator } from "../coordinator/coordinator.js";
import { createDirectory, createWitness } from "../directory/directory.js";
import { createIdentityResolver } from "../server/identity.js";
import { sig, kem } from "../lib/pq.js";
import { b64 } from "../lib/util.js";

export const LAYOUT = [
  { id: "lab-us-east", label: "The AI Lab, US East", region: "us-e", country: "United States", domain: "lab-cloud-a", org: "the-ai-lab" },
  { id: "lab-us-west", label: "The AI Lab, US West", region: "us-w", country: "United States", domain: "lab-cloud-b", org: "the-ai-lab" },
  { id: "lab-india", label: "The AI Lab, India", region: "in", country: "India", domain: "lab-cloud-a", org: "the-ai-lab" },
  { id: "partner-eu", label: "A company node (example)", region: "eu", country: "Germany", domain: "partner-eu", org: "partner-eu", partner: true },
  { id: "partner-za", label: "A nonprofit node (example)", region: "za", country: "South Africa", domain: "partner-za", org: "partner-za", partner: true },
];

export async function startStack({ identity, basePort = 0, host = "127.0.0.1", quiet = true, auditEveryMs = 0 } = {}) {
  const root = await mkdtemp(join(tmpdir(), "tip-vault-stack-"));
  const auditSig = sig.keygen(), auditKem = kem.keygen(), logKey = sig.keygen(), witKey = sig.keygen();
  const port = (i) => (basePort ? basePort + i : 0);
  const gws = [];
  for (let i = 0; i < LAYOUT.length; i++) gws.push(await createGateway({ dataDir: join(root, LAYOUT[i].id), placeId: LAYOUT[i].id, region: LAYOUT[i].region, domain: LAYOUT[i].domain, identity, auditPub: auditSig.publicKey, port: port(i), host, quiet, sweepMs: 3600e3 }));
  const places = LAYOUT.map((p, i) => ({ ...p, url: `http://${host}:${gws[i].port}` }));
  const coord = await createCoordinator({ dataDir: join(root, "audit"), places, sigSk: auditSig.secretKey, sigPub: auditSig.publicKey, kemSk: auditKem.secretKey, kemPub: auditKem.publicKey, identity, port: port(10), host, quiet, auditEveryMs });
  const witness = createWitness({ sk: witKey.secretKey, logPub: logKey.publicKey });
  const dir = await createDirectory({ dataDir: join(root, "keylog"), logSk: logKey.secretKey, identity, witnesses: [witness], port: port(11), host, quiet });
  const config = {
    enabled: true, version: 1,
    places: places.map(({ id, label, region, country, domain, org, partner, url }) => ({ id, label, region, country, domain, org, partner: !!partner, url })),
    default_places: ["lab-us-east", "lab-us-west", "lab-india"],
    coordinator: { url: `http://${host}:${coord.port}`, kem_pub: b64(auditKem.publicKey), sig_pub: b64(auditSig.publicKey) },
    directory: { url: `http://${host}:${dir.port}`, log_pub: b64(logKey.publicKey), witness_pubs: [b64(witKey.publicKey)] },
    alpha: true,
  };
  return { config, gws, coord, dir, root, async stop() { await coord.close(); await dir.close(); for (const g of gws) await g.close(); await rm(root, { recursive: true, force: true }); } };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const arg = (k, d) => { const i = process.argv.indexOf(k); return i > 0 ? process.argv[i + 1] : d; };
  const file = arg("--identity-file");
  const identity = file ? createIdentityResolver({ staticMap: JSON.parse((await import("node:fs")).readFileSync(file, "utf8")) }) : createIdentityResolver({ baseUrl: arg("--identity-url", "http://localhost:4000") });
  const s = await startStack({ identity, basePort: Number(arg("--base-port", "7700")), quiet: false, auditEveryMs: 60000 });
  console.log(JSON.stringify(s.config, null, 1));
  process.on("SIGINT", async () => { await s.stop(); process.exit(0); });
}
