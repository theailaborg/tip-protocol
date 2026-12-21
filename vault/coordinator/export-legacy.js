// Before rolling back the audit service to a version that keeps its records in JSON files:
//   docker compose -f docker-compose.node-control.yml run --rm --no-deps vault-audit node coordinator/export-legacy.js /data
// Stop the audit service first. Writes every record to the files that version reads; the next
// start of this version imports them again (coordinator/repo.js).
import { openRepo, exportLegacy } from "./repo.js";
const dir = process.argv[2] ?? process.env.VAULT_DATA_DIR;
if (!dir) { console.error("usage: node coordinator/export-legacy.js <data folder>"); process.exit(2); }
const repo = openRepo(dir);
const r = exportLegacy(dir, repo); repo.close();
console.log(`exported ${r.objects} file records for rollback`);
