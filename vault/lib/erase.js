// Deleting a whole vault (SPEC section 24): the rules shared by the page, the places and the audit
// service. The request can be taken back until a day before the first file can be deleted.
import { TRASH_MS } from "./state.js";
export const ERASE_WAIT_MS = TRASH_MS;
// Keeping the vault ends a day before the first file can be deleted, so there is time to bring a
// large vault back from Trash.
export const KEEP_CUTOFF_MS = 86400e3;
export const ERASE_ID_RE = /^[A-Za-z0-9_-]{22}$/;
// Days to wait for object storage to drop deleted versions. S3 drops them after 8 days. Azure
// deletes them after 1 day, keeps them 7 more (soft delete), and does not promise when its rule
// runs, so the wait leaves several days over the settings.
export const STORAGE_BACKUP_DAYS = 14;
// What an erasure certificate says was kept, in words.
export const ERASURE_KEPT = {
  "deletion-markers": "At each place, a marker with each file's random number and your TIP-ID, so a deleted file can never come back.",
  "key-log-entries": "Your vault's public sharing keys in the public key log, which nobody can take entries out of.",
  "billing-records": "How much you stored and when, and whether it was paid, without file names, for bills and tax records.",
  "link-blocks": "A block on public links, if one was set for abuse.",
  "others-records": "Records of files and folders other people own that name you, such as who a file was shared with.",
  "server-backups": "Backup copies of our servers' disks, for up to five weeks. They can hold records about your vault, never your files.",
  "erasure-record": "Your deletion request and this certificate.",
};
