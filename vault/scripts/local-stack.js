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
import { createHash } from "node:crypto";

export const LAYOUT = [
  // US East keeps a separate backup that meets every rule (lib/places.js), so a file may live there alone.
  { id: "lab-us-east", label: "The AI Lab, US East", region: "us-e", country: "United States", domain: "lab-cloud-a", org: "the-ai-lab", account: "lab-a-1", backup: { region: "us-e2", label: "US East 2", account: "lab-backup-1", lock_days: 30 } },
  { id: "lab-us-west", label: "The AI Lab, US West", region: "us-w", country: "United States", domain: "lab-cloud-b", org: "the-ai-lab", account: "lab-b-1" },
  { id: "lab-india", label: "The AI Lab, India", region: "in", country: "India", domain: "lab-cloud-a", org: "the-ai-lab", account: "lab-a-1" },
  { id: "partner-eu", label: "A company node (example)", region: "eu", country: "Germany", domain: "partner-eu", org: "partner-eu", partner: true, account: "p-eu" },
  { id: "partner-za", label: "A nonprofit node (example)", region: "za", country: "South Africa", domain: "partner-za", org: "partner-za", partner: true, account: "p-za" },
];

// membership: an organization roster resolver (server/membership.js). access: per place id,
// { allow: [{ tip_id, kind }] } makes that place keep files only for approved TIP-IDs.
// nodeOrgs: per place id, the TIP-ID of the organization whose own node it is on. Who may store there
// comes from standings signed with billingPub's key, as VP sends them.
// strict: places and the audit service enforce the fresh check to delete for good and upload
// tickets from the start (SPEC sections 13a and 16a), as production will once both are on.
export async function startStack({ identity, basePort = 0, host = "127.0.0.1", quiet = true, auditEveryMs = 0, relayToken = null, features = { sharing: true, owners: true, ctid: true, comments: true }, membership = null, access = {}, strict = false, nodeOrgs = {}, billingPub = null, freeLinks = null } = {}) {
  const root = await mkdtemp(join(tmpdir(), "tip-vault-stack-"));
  const auditSig = sig.keygen(), auditKem = kem.keygen(), logKey = sig.keygen(), witKey = sig.keygen();
  const port = (i) => (basePort ? basePort + i : 0);
  const gws = [];
  for (let i = 0; i < LAYOUT.length; i++) gws.push(await createGateway({ ...(strict ? { eraseFrom: 0, requireTicket: true } : {}), dataDir: join(root, LAYOUT[i].id), placeId: LAYOUT[i].id, region: LAYOUT[i].region, domain: LAYOUT[i].domain, identity, membership, auditPub: auditSig.publicKey, ...(nodeOrgs[LAYOUT[i].id] ? { nodeOrg: nodeOrgs[LAYOUT[i].id] } : {}), port: port(i), host, quiet, sweepMs: 3600e3, ...(access[LAYOUT[i].id] ? { accessMode: "approved", allow: access[LAYOUT[i].id].allow } : {}) }));
  const tested = new Date().toISOString();
  const places = LAYOUT.map((p, i) => ({ ...p, ...(p.backup ? { backup: { ...p.backup, restore_tested: tested } } : {}), ...(access[p.id] || nodeOrgs[p.id] ? { restricted: true } : {}), ...(nodeOrgs[p.id] ? { node_org: nodeOrgs[p.id] } : {}), url: `http://${host}:${gws[i].port}` }));
  const coord = await createCoordinator({ ...(strict ? { eraseFrom: 0, requireTicket: true } : {}), dataDir: join(root, "audit"), places, membership, ...(billingPub ? { billingPub } : {}), ...(freeLinks ? { freeLinkBytes: freeLinks.bytes, freeLinkFrom: freeLinks.from } : {}), relayTokenSha256: relayToken ? createHash("sha256").update(relayToken).digest("hex") : undefined, sigSk: auditSig.secretKey, sigPub: auditSig.publicKey, kemSk: auditKem.secretKey, kemPub: auditKem.publicKey, identity, port: port(10), host, quiet, auditEveryMs, allowComments: true, allowEditors: true });
  const witness = createWitness({ sk: witKey.secretKey, logPub: logKey.publicKey });
  const dir = await createDirectory({ dataDir: join(root, "keylog"), logSk: logKey.secretKey, identity, witnesses: [witness], port: port(11), host, quiet });
  const config = {
    enabled: true, version: 1,
    places: places.map(({ id, label, region, country, domain, org, partner, url, account, backup, restricted, node_org }) => ({ id, label, region, country, domain, org, partner: !!partner, url, account, ...(backup ? { backup } : {}), ...(restricted ? { restricted: true } : {}), ...(node_org ? { node: true } : {}) })),
    default_places: ["lab-us-east", "lab-us-west", "lab-india"],
    coordinator: { url: `http://${host}:${coord.port}`, kem_pub: b64(auditKem.publicKey), sig_pub: b64(auditSig.publicKey) },
    directory: { url: `http://${host}:${dir.port}`, log_pub: b64(logKey.publicKey), witness_pubs: [b64(witKey.publicKey)] },
    alpha: true,
    // A strict stack wants Trash and upload tickets from the vault page too.
    features: strict ? { ...features, trash: true, tickets: true, folders: true, shared_folders: true, links: true, uploads: true, comments: true } : features,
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
