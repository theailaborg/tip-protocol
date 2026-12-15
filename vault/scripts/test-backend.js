// Runs the whole place test suite against a local emulator, never a real cloud:
//   node scripts/test-backend.js s3      Adobe S3Mock in Docker (or VAULT_TEST_S3_ENDPOINT, e.g. a MinIO you run)
//   node scripts/test-backend.js azure   Azurite from devDependencies, in memory, telemetry off
// Extra arguments are test files (default: every test/*.test.js). The emulator is stopped at the end.
import { spawn, execFileSync } from "node:child_process";
import { createServer } from "node:net";
import { readdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const [kind, ...files] = process.argv.slice(2);
const tests = files.length ? files : readdirSync(join(root, "test")).filter((f) => f.endsWith(".test.js")).map((f) => join("test", f));
const S3MOCK_IMAGE = process.env.VAULT_TEST_S3MOCK_IMAGE ?? "adobe/s3mock:4.7.0";
const freePort = () => new Promise((r) => { const s = createServer(); s.listen(0, "127.0.0.1", () => { const p = s.address().port; s.close(() => r(p)); }); });
const waitFor = async (fn, what) => { for (let k = 0; k < 120; k++) { try { if (await fn()) return; } catch {} await new Promise((r) => setTimeout(r, 500)); } throw new Error(`${what} did not start`); };
const cleanup = [];
const stopAll = () => { for (const f of cleanup.reverse()) { try { f(); } catch {} } };
process.on("SIGINT", () => { stopAll(); process.exit(130); });

let env;
try {
  if (kind === "s3") {
    let endpoint = process.env.VAULT_TEST_S3_ENDPOINT;
    if (!endpoint) {
      const port = await freePort();
      const id = execFileSync("docker", ["run", "-d", "--rm", "-p", `127.0.0.1:${port}:9090`, S3MOCK_IMAGE], { encoding: "utf8" }).trim();
      cleanup.push(() => execFileSync("docker", ["rm", "-f", id], { stdio: "ignore" }));
      endpoint = `http://127.0.0.1:${port}`;
    }
    // Emulator-only keys; nothing here is a real credential.
    env = { VAULT_STORE: "s3", VAULT_S3_ENDPOINT: endpoint, VAULT_S3_FORCE_PATH_STYLE: "1", VAULT_S3_REGION: "us-east-1", VAULT_S3_BUCKET: "tip-vault-test", VAULT_S3_PREFIX: "t/{data_dir}/", AWS_ACCESS_KEY_ID: process.env.VAULT_TEST_S3_KEY ?? "emulator", AWS_SECRET_ACCESS_KEY: process.env.VAULT_TEST_S3_SECRET ?? "emulator-secret" };
    const { S3Client, CreateBucketCommand, ListBucketsCommand } = await import("@aws-sdk/client-s3");
    const c = new S3Client({ region: "us-east-1", endpoint, forcePathStyle: true, credentials: { accessKeyId: env.AWS_ACCESS_KEY_ID, secretAccessKey: env.AWS_SECRET_ACCESS_KEY } });
    await waitFor(async () => { await c.send(new ListBucketsCommand({})); return true; }, "the S3 emulator");
    await c.send(new CreateBucketCommand({ Bucket: env.VAULT_S3_BUCKET })).catch((e) => { if (!/BucketAlready/.test(e.name)) throw e; });
  } else if (kind === "azure") {
    const port = await freePort();
    const p = spawn(join(root, "node_modules/.bin/azurite-blob"), ["--blobHost", "127.0.0.1", "--blobPort", String(port), "--inMemoryPersistence", "--silent", "--disableTelemetry", "--skipApiVersionCheck"], { stdio: "ignore" });
    cleanup.push(() => p.kill());
    // Azurite's published development account (the same for every Azurite install).
    const conn = `DefaultEndpointsProtocol=http;AccountName=devstoreaccount1;AccountKey=Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw==;BlobEndpoint=http://127.0.0.1:${port}/devstoreaccount1;`;
    env = { VAULT_STORE: "azure", VAULT_AZURE_CONNECTION_STRING: conn, VAULT_AZURE_CONTAINER: "tip-vault-test", VAULT_AZURE_PREFIX: "t/{data_dir}/" };
    const { BlobServiceClient } = await import("@azure/storage-blob");
    const cc = BlobServiceClient.fromConnectionString(conn).getContainerClient(env.VAULT_AZURE_CONTAINER);
    await waitFor(async () => { await cc.createIfNotExists(); return true; }, "Azurite");
  } else {
    console.error("usage: node scripts/test-backend.js s3|azure [test files]"); process.exit(2);
  }
  console.log(`[test-backend] ${kind}: running ${tests.length} test files`);
  const code = await new Promise((r) => {
    const t = spawn(process.execPath, ["--test", "--test-concurrency=1", ...tests], { cwd: root, stdio: "inherit", env: { ...process.env, ...env } });
    t.on("exit", (c) => r(c ?? 1));
  });
  stopAll(); process.exit(code);
} catch (e) { console.error("[test-backend]", e.message); stopAll(); process.exit(1); }
