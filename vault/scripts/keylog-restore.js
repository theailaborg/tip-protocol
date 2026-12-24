// Checks or restores a backup of the key log (SPEC section 25a, deploy/RUNBOOK.md). Run it on a computer
// you trust: the restore key and the log's signing key are readable there.
//   node scripts/keylog-restore.js --check --key <restore key> --log-pub <public key> --in <folder>
//   node scripts/keylog-restore.js --out <new folder> --key ... --log-pub ... --in <folder>
// --in is a folder with every key log backup from the storage (names that start with "keylog").
// --log-pub is VAULT_LOG_PUB as the witness has it. Prints no personal data and no keys.
import { mkdirSync, readdirSync, existsSync, readFileSync, writeFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { rebuild } from "../directory/backup.js";
import { unb64 } from "../lib/util.js";

const arg = (n) => { const i = process.argv.indexOf("--" + n); return i > 0 ? process.argv[i + 1] : null; };
const die = (m) => { console.error(m); process.exit(1); };
const check = process.argv.includes("--check"), out = arg("out"), dir = arg("in");
if (!arg("key") || !dir || !arg("log-pub") || check === !!out) die("Usage: keylog-restore.js (--check | --out <new folder>) --key <file> --log-pub <base64,...> --in <folder of backups>");
if (out && existsSync(out) && readdirSync(out).length) die("The output folder is not empty. Nothing was changed.");
let started = false;
try {
  const { log, secrets, info } = await rebuild({ files: readdirSync(dir).map((f) => join(dir, f)), key: JSON.parse(readFileSync(arg("key"), "utf8")), logPubs: arg("log-pub").split(",").map(unb64) });
  for (const f of info.refused) console.log("Skipped " + f);
  console.log(`Full backup made ${new Date(info.full_at).toISOString()}, signed by the key log, then ${info.after_full} later entries, the last backed up ${new Date(info.last_at).toISOString()}.`);
  console.log(`Entries: ${info.entries}. Root: ${info.root}`);
  if (!check) {
    started = true; for (const d of ["data", "secrets"]) mkdirSync(join(out, d), { recursive: true, mode: 0o700 });
    for (const [name, text] of Object.entries(secrets)) { if (!/^[a-z-]+\.json$/.test(name)) throw new Error("unexpected file name in the backup"); writeFileSync(join(out, "secrets", name), text, { mode: 0o600 }); }
    // Tells the key log to publish nothing until every witness agrees that this log continues theirs.
    writeFileSync(join(out, "data", "log.json"), JSON.stringify({ ...log, restored: { at: Date.now(), entries: info.entries } }), { mode: 0o600 });
    console.log(`Restored to ${out}`);
  } else console.log("Check passed. Nothing was kept.");
} catch (e) { console.error("Not restored: " + e.message); process.exitCode = 1; if (started) for (const d of ["data", "secrets"]) rmSync(join(out, d), { recursive: true, force: true }); }
