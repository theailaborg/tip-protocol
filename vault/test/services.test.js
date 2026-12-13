// Each service starts as its own process, the way Docker runs it, and answers its health check.
// (The key log once waited forever at start-up on an import cycle that tests importing the
// modules directly could not see.)
import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { sig, kem } from "../lib/pq.js";
import { b64 } from "../lib/util.js";

const root = await mkdtemp(join(tmpdir(), "tip-vault-svc-"));
test.after(() => rm(root, { recursive: true, force: true }));
const keyFile = async (name, obj) => { const f = join(root, name); await writeFile(f, JSON.stringify(obj), { mode: 0o600 }); return f; };
const logK = sig.keygen(), witK = sig.keygen(), audS = sig.keygen(), audK = kem.keygen();
const port = 27000 + Math.floor(Math.random() * 2000);

async function start(script, env, healthPath, p) {
  const child = spawn(process.execPath, [script], { cwd: new URL("..", import.meta.url).pathname, env: { ...process.env, VAULT_HOST: "127.0.0.1", VAULT_PORT: String(p), ...env }, stdio: ["ignore", "pipe", "pipe"] });
  let out = ""; child.stdout.on("data", (d) => (out += d)); child.stderr.on("data", (d) => (out += d));
  let exit = null; child.on("exit", (c) => (exit = c));
  for (let i = 0; i < 60; i++) {
    await new Promise((r) => setTimeout(r, 100));
    if (exit !== null) break;
    try { const r = await fetch(`http://127.0.0.1:${p}${healthPath}`); if (r.status < 500) return child; } catch {}
  }
  child.kill(); assert.fail(`${script} did not start (exit ${exit}): ${out.slice(0, 400)}`);
}

test("the place, audit service, key log and witness each start as a service", async () => {
  const kids = [];
  try {
    kids.push(await start("directory/witness-server.js", { VAULT_WITNESS_KEY_FILE: await keyFile("w.json", { sig_sk: b64(witK.secretKey), sig_pub: b64(witK.publicKey) }), VAULT_LOG_PUB: b64(logK.publicKey), VAULT_LOG_URL: `http://127.0.0.1:${port + 1}`, VAULT_WITNESS_STATE: join(root, "ws.json") }, "/v1/witness/health", port));
    kids.push(await start("directory/directory.js", { VAULT_DATA_DIR: join(root, "kl"), VAULT_LOG_KEY_FILE: await keyFile("l.json", { sig_sk: b64(logK.secretKey), sig_pub: b64(logK.publicKey) }), VAULT_IDENTITY_URL: "http://127.0.0.1:9", VAULT_WITNESS_URLS: `http://127.0.0.1:${port}` }, "/v1/dir/checkpoint", port + 1));
    kids.push(await start("server/gateway.js", { VAULT_DATA_DIR: join(root, "p"), VAULT_PLACE_ID: "p1", VAULT_IDENTITY_URL: "http://127.0.0.1:9" }, "/v1/vault/health", port + 2));
    await writeFile(join(root, "places.json"), JSON.stringify([{ id: "p1", url: `http://127.0.0.1:${port + 2}`, region: "r", domain: "d" }]));
    kids.push(await start("coordinator/coordinator.js", { VAULT_DATA_DIR: join(root, "a"), VAULT_AUDIT_KEY_FILE: await keyFile("a.json", { sig_sk: b64(audS.secretKey), sig_pub: b64(audS.publicKey), kem_sk: b64(audK.secretKey), kem_pub: b64(audK.publicKey) }), VAULT_PLACES_FILE: join(root, "places.json"), VAULT_IDENTITY_URL: "http://127.0.0.1:9", VAULT_AUDIT_EVERY_MS: "0" }, "/v1/coord/health", port + 3));
  } finally { for (const k of kids) k.kill(); }
});
