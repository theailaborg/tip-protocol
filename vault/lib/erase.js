// Deleting a whole vault (SPEC section 24): the rules shared by the page, the places and the audit
// service. The request can be taken back for as long as a file stays in Trash.
import { TRASH_MS } from "./state.js";
export const ERASE_WAIT_MS = TRASH_MS;
export const ERASE_ID_RE = /^[A-Za-z0-9_-]{22}$/;
// Object storage at the places drops deleted versions after this many days.
export const STORAGE_BACKUP_DAYS = 7;
// What an erasure certificate says was kept, in words.
export const ERASURE_KEPT = {
  "deletion-markers": "At each place, a marker with each file's random number and your TIP-ID, so a deleted file can never come back.",
  "key-log-entries": "Your vault's public sharing keys in the public key log, which nobody can take entries out of.",
  "usage-ledger": "How much you stored and when, without file names, for bills and tax records.",
  "erasure-record": "Your deletion request and this certificate.",
};
