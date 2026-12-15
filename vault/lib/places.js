// Where copies live. A file is kept in two places by default (founder decision, 2026-12-14), and
// the owner may choose one place instead (founder decision, 2026-12-15: "we should not force to
// select 2 locations"); two copies is the most for now, at the same price. The AI Lab can switch
// the second copy off (an operations switch, because the machines are backed up); that switch
// keeps a file in one place only where the place keeps a separate backup that meets every rule
// below, so one login, one region or one mistake cannot remove both. Used by the audit service
// (which enforces it) and by the vault page (which explains it).
export const BACKUP_TEST_MAX_DAYS = 92;
export const BACKUP_LOCK_MIN_DAYS = 7;
export const DEFAULT_COPIES = 2;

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

// How many copies a file needs. `max` is the service's target (default 2). The owner's choice is
// kept: one copy when they asked for one, on any place. Operations switching the second copy off
// (secondCopy false) brings a file down to one copy only on a place with a qualifying backup.
export function copiesWanted(want, primary, max = DEFAULT_COPIES, now = Date.now(), { secondCopy = true } = {}) {
  const top = Math.max(1, Number.isSafeInteger(max) ? max : DEFAULT_COPIES);
  const w = Math.min(Math.max(1, Number.isSafeInteger(want) ? want : top), top);
  const oneOk = backupQualifies(primary, now).ok;
  if (!secondCopy && oneOk) return 1;
  return w;
}

// What the owner is told about where a file is kept, honest in every state. `copies` are the
// audit service's copies ({ state, place }), `target` the copies wanted now.
//   kept                  every wanted copy answered its last check, in two or more places
//   kept-one-backed-up    one place, whose backup is in another region and account, locked, restore-tested
//   kept (one place)      the owner chose one place and its copy answered its last check
//   repairing             fewer copies than wanted answer; the audit service is making one
//   checking              no copy answered its last check yet, none is known lost
//   at-risk               no copy is left
//   deleted               the file was deleted
export function copyStatus({ copies, target, secondCopy = true, deleted = false, now = Date.now() }) {
  const healthy = copies.filter((c) => c.state === "healthy"), live = copies.filter((c) => c.state !== "lost");
  const regions = new Set(healthy.map((c) => c.place?.region)).size;
  const orgs = new Set(healthy.map((c) => c.place?.org ?? c.place?.domain)).size;
  const backedUp = healthy.some((c) => backupQualifies(c.place, now).ok);
  const base = { v: 1, target, healthy: healthy.length, live: live.length, regions, organizations: orgs, second_copy: secondCopy ? "on" : "off", backup_locked: backedUp };
  const n = healthy.length;
  if (deleted) return { ...base, state: "deleted", text: "Deleted" };
  if (n >= 2 && n >= target) return { ...base, state: "kept", text: `Kept in ${n} places` };
  if (n === 1 && target === 1 && backedUp) return { ...base, state: "kept-one-backed-up", text: "Kept in 1 place with a locked backup" };
  if (n === 1 && target === 1) return { ...base, state: "kept", text: "Kept in 1 place" };
  if (n >= 1) return { ...base, state: "repairing", text: n === 1 ? "Kept in 1 place, making a second copy" : `Kept in ${n} places, making another copy` };
  if (live.length) return { ...base, state: "checking", text: "Being checked, no copy answered its last check yet" };
  return { ...base, state: "at-risk", text: "At risk, no copy is left" };
}
