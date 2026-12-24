// Checks or restores a backup of the audit service (SPEC section 25, deploy/RUNBOOK.md). Run it on a
// computer you trust: the restore key and the restored records are readable there.
//   node scripts/audit-restore.js --check --key <restore key> --audit-pub <public key> --in <backup>
//   node scripts/audit-restore.js --out <new folder> --vp-ledger <file> --key ... --audit-pub ... --in ...
// --audit-pub is VAULT_AUDIT_PUB as the places have it. --vp-ledger is VP's billing list (RUNBOOK),
// or "none" when VP holds no entry newer than the backup. Prints no personal data and no keys.
import { DatabaseSync } from "node:sqlite";
import { mkdtempSync, mkdirSync, readdirSync, existsSync, readFileSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { openBackup, mergeLedger } from "../coordinator/backup.js";
import { unb64 } from "../lib/util.js";

const arg = (n) => { const i = process.argv.indexOf("--" + n); return i > 0 ? process.argv[i + 1] : null; };
const die = (m) => { console.error(m); process.exit(1); };
const check = process.argv.includes("--check"), out = arg("out"), ledger = arg("vp-ledger");
if (!arg("key") || !arg("in") || !arg("audit-pub") || check === !!out) die("Usage: audit-restore.js (--check | --out <new folder> --vp-ledger <file|none>) --key <file> --audit-pub <base64,...> --in <backup>");
if (out && !ledger) die("Give VP's billing list with --vp-ledger, or --vp-ledger none if VP holds nothing newer.");
if (out && existsSync(out) && readdirSync(out).length) die("The output folder is not empty. Nothing was changed.");
const work = check ? mkdtempSync(join(tmpdir(), "tip-vault-check-")) : out;
let done = false;
try {
  for (const d of ["data", "secrets"]) mkdirSync(join(work, d), { recursive: true, mode: 0o700 });
  const f = join(work, "data", "audit.db");
  const b = await openBackup({ file: arg("in"), key: JSON.parse(readFileSync(arg("key"), "utf8")), auditPubs: arg("audit-pub").split(",").map(unb64), into: f });
  const db = new DatabaseSync(f); let files;
  try {
    files = db.prepare("SELECT name, bytes FROM backup_files").all();
    for (const x of files) if (!/^(data|secrets)\/[a-z-]+\.jsonl?$/.test(x.name)) throw new Error("unexpected file name in the backup");
    if (!check) { for (const x of files) writeFileSync(join(work, x.name), x.bytes, { mode: 0o600 }); db.exec("PRAGMA secure_delete = ON; DROP TABLE backup_files; VACUUM");
      // Tells the service to catch up with the places before it answers anyone.
      db.prepare("INSERT OR REPLACE INTO kv (k, json) VALUES ('restored', ?)").run(JSON.stringify({ at: Date.now(), made_at: b.made_at })); }
  } finally { db.close(); }
  console.log(`Backup made ${new Date(b.made_at).toISOString()}, signed by the audit service, complete.`);
  console.log("Rows: " + Object.entries(b.rows).map(([k, n]) => `${k} ${n}`).join(", "));
  console.log(`Billing entries: ${b.usage_seq}. Other files: ${files.map((x) => x.name).join(", ")}`);
  if (!check) {
    const lines = (p) => (existsSync(p) ? readFileSync(p, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l)) : []);
    const lf = join(work, "data", "usage.jsonl"), ours = lines(lf);
    if (ledger !== "none") {
      if (!existsSync(ledger)) throw new Error("VP's billing list was not found");
      const vps = lines(ledger), all = mergeLedger(ours, vps), pf = join(work, "data", "usage-push.json");
      writeFileSync(lf, all.map((e) => JSON.stringify(e) + "\n").join(""), { mode: 0o600 });
      const push = existsSync(pf) ? JSON.parse(readFileSync(pf, "utf8")) : { months_sent: {} };
      writeFileSync(pf, JSON.stringify({ ...push, cursor: vps.reduce((m, e) => Math.max(m, e.seq), 0) }), { mode: 0o600 });
      console.log(`Billing entries added from VP: ${all.length - ours.length}`);
    }
    console.log(`Restored to ${out}`);
  } else console.log("Check passed. Nothing was kept.");
  done = true;
} catch (e) { console.error("Not restored: " + e.message); process.exitCode = 1; }
finally { if (check) rmSync(work, { recursive: true, force: true }); else if (!done) for (const d of ["data", "secrets"]) rmSync(join(work, d), { recursive: true, force: true }); }
