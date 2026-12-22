// Sends the audit service's encrypted backups to an Azure container (SPEC section 25). It sees
// only encrypted files. Its credential is a container SAS that allows "create" and nothing else:
// it can add a file, never read, replace, list or delete one. The address holds that credential, so it
// is never logged, and storage errors are logged by code only.
import { ContainerClient } from "@azure/storage-blob";
import { createReadStream, rmSync, statSync } from "node:fs";
import { createHash } from "node:crypto";
import { join } from "node:path";
import { checkBlobUrl } from "../server/store-azure.js";
import { waitingFiles, writeJson, readJson, backupMadeAt } from "./backup.js";

export function checkSendUrl(url) {
  checkBlobUrl(url); const q = new URL(url).searchParams;
  if (q.get("sp") !== "c") throw new Error("the backup address must allow create and nothing else (sp=c)");
  if (q.get("sr") !== "c") throw new Error("the backup address must be for one container (sr=c)");
  return { expires: Date.parse(q.get("se") ?? "") || null };
}
const md5 = async (f) => { const h = createHash("md5"); for await (const c of createReadStream(f)) h.update(c); return h.digest("base64"); };

// Sends every waiting file, oldest first, and removes each once storage confirms it has the same bytes.
export async function sendWaiting({ url, outDir, log = () => {}, client = null, now = Date.now }) {
  const { expires } = checkSendUrl(url), cc = client ?? new ContainerClient(url, undefined, { retryOptions: { maxTries: 3 } }); let sent = 0;
  if (expires && expires - now() < 30 * 86400e3) log("the storage pass for backups ends on", new Date(expires).toISOString().slice(0, 10));
  for (const name of waitingFiles(outDir)) {
    const f = join(outDir, name);
    try {
      const size = statSync(f).size, want = await md5(f);
      // One Put Blob, which "create" allows; it fails if the name is taken.
      const r = await cc.getBlockBlobClient(name).upload(() => createReadStream(f), size, { conditions: { ifNoneMatch: "*" }, blobHTTPHeaders: { blobContentType: "application/octet-stream" } });
      if (!r.contentMD5 || Buffer.from(r.contentMD5).toString("base64") !== want) throw Object.assign(new Error("changed on the way"), { code: "MD5" });
    } catch (e) {
      // A name taken already: an earlier try arrived and its answer was lost (names are random).
      if (e?.code !== "BlobAlreadyExists" && e?.code !== "UnauthorizedBlobOverwrite") { log("backup not sent", name, e?.code ?? e?.statusCode ?? "no answer"); return { sent, failed: name }; }
    }
    writeJson(join(outDir, "sent.json"), { name, made_at: backupMadeAt(name), sent_at: now(), pass_expires: expires });
    rmSync(f, { force: true }); sent++; log("backup sent", name);
  }
  return { sent, failed: null };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const env = process.env, outDir = env.VAULT_BACKUP_DIR ?? "/backup", beat = "/tmp/backup-send.json";
  if (process.argv[2] === "--health") process.exit(Date.now() - (readJson(beat)?.at ?? 0) < 20 * 60e3 ? 0 : 1);
  const url = env.VAULT_BACKUP_URL, log = (...a) => console.log("[vault backup]", ...a);
  try { checkSendUrl(url ?? ""); } catch (e) { console.error("[vault backup]", e.message); process.exit(1); }
  const loop = async () => { try { await sendWaiting({ url, outDir, log }); } catch (e) { log("send failed", e?.code ?? e?.name); } writeJson(beat, { at: Date.now() }); setTimeout(loop, 5 * 60e3); };
  for (const s of ["SIGTERM", "SIGINT"]) process.on(s, () => process.exit(0));
  log("sending backups from", outDir); loop();
}
