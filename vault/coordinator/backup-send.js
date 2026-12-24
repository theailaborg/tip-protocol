// Sends the encrypted backups of the audit service and the key log to an Azure container (SPEC
// sections 25 and 25a). It sees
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
  // A key log entry goes first: the key log is waiting for it.
  const files = waitingFiles(outDir), one = (n) => n.startsWith("keylogadd-");
  for (const name of [...files.filter(one), ...files.filter((n) => !one(n))]) {
    const f = join(outDir, name);
    try {
      const size = statSync(f).size, want = await md5(f);
      // One Put Blob, which "create" allows; it fails if the name is taken.
      const r = await cc.getBlockBlobClient(name).upload(() => createReadStream(f), size, { conditions: { ifNoneMatch: "*" }, blobHTTPHeaders: { blobContentType: "application/octet-stream" } });
      if (!r.contentMD5 || Buffer.from(r.contentMD5).toString("base64") !== want) throw Object.assign(new Error("changed on the way"), { code: "MD5" });
    } catch (e) {
      if (e?.code === "ENOENT") continue; // the key log gave up on this entry and took it back
      // A name taken already: an earlier try arrived and its answer was lost (names are random).
      if (e?.code !== "BlobAlreadyExists" && e?.code !== "UnauthorizedBlobOverwrite") { log("backup not sent", name, e?.code ?? e?.statusCode ?? "no answer"); return { sent, failed: name }; }
    }
    if (!one(name)) writeJson(join(outDir, "sent.json"), { name, made_at: backupMadeAt(name), sent_at: now(), pass_expires: expires });
    rmSync(f, { force: true }); sent++; log("backup sent", name);
  }
  return { sent, failed: null };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  // Folders, comma separated. Each has its own loop, so a large backup never holds up a key log entry.
  const env = process.env, dirs = (env.VAULT_BACKUP_DIR ?? "/backup").split(",").filter(Boolean), beat = (i) => `/tmp/backup-send-${i}.json`;
  if (process.argv[2] === "--health") process.exit(dirs.every((_, i) => Date.now() - (readJson(beat(i))?.at ?? 0) < 20 * 60e3) ? 0 : 1);
  const url = env.VAULT_BACKUP_URL, log = (...a) => console.log("[vault backup]", ...a); let expires = null;
  try { ({ expires } = checkSendUrl(url ?? "")); } catch (e) { console.error("[vault backup]", e.message); process.exit(1); }
  const loop = async (outDir, i) => {
    let ok = false; try { ok = !(await sendWaiting({ url, outDir, log })).failed; } catch (e) { log("send failed", e?.code ?? e?.name); }
    if (Date.now() - (readJson(beat(i))?.at ?? 0) > 30e3) writeJson(beat(i), { at: Date.now() });
    setTimeout(loop, ok ? 1000 : 15e3, outDir, i);
  };
  const remind = () => { if (expires && expires - Date.now() < 30 * 86400e3) log("the storage pass for backups ends on", new Date(expires).toISOString().slice(0, 10)); };
  remind(); setInterval(remind, 86400e3);
  for (const s of ["SIGTERM", "SIGINT"]) process.on(s, () => process.exit(0));
  log("sending backups from", dirs.join(" and ")); dirs.forEach(loop);
}
