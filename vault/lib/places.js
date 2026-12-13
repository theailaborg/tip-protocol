// Where copies live. The plan never offers one copy on its own: a single place is allowed only
// when that place keeps a separate backup that meets every rule below, so one login, one
// region or one mistake cannot remove both. Used by the audit service (which enforces it) and
// by the vault page (which explains it).
export const BACKUP_TEST_MAX_DAYS = 92;
export const BACKUP_LOCK_MIN_DAYS = 7;

export function backupQualifies(place, now = Date.now()) {
  const b = place?.backup;
  if (!b || typeof b !== "object") return { ok: false, why: "no separate backup" };
  if (!b.region || b.region === place.region) return { ok: false, why: "the backup is in the same region" };
  if (!b.account || !place.account || b.account === place.account) return { ok: false, why: "the backup is in the same account" };
  if (!(Number(b.lock_days) >= BACKUP_LOCK_MIN_DAYS)) return { ok: false, why: "the backup can be deleted too soon" };
  const t = Date.parse(b.restore_tested ?? "");
  if (!Number.isFinite(t) || now - t > BACKUP_TEST_MAX_DAYS * 86400e3 || t > now + 86400e3) return { ok: false, why: "a restore has not been tested lately" };
  return { ok: true, why: "" };
}

// How many copies a file needs. One is allowed only for a place with a qualifying backup.
export function copiesWanted(want, primary, max = 3, now = Date.now()) {
  const w = Math.min(Math.max(1, Number.isSafeInteger(want) ? want : 3), max);
  return w === 1 && !backupQualifies(primary, now).ok ? Math.min(2, max) : w;
}
