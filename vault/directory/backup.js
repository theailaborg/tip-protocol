// Backups of the key log (SPEC section 25a). Witnesses and people remember the newest checkpoint they
// saw, so a restored log that lacks one entry it once published is refused by all of them, for
// good. A daily copy is therefore not enough: every new entry is in storage before any
// checkpoint covers it. Files and the sender are the audit service's (coordinator/backup.js).
import { createHash } from "node:crypto";
import { existsSync, readFileSync, unlinkSync } from "node:fs";
import { join } from "node:path";
import { sealFile, openSealed, schedule, trimUnsent } from "../coordinator/backup.js";
import { leafHash, mth } from "../lib/translog.js";
import { te, td, b64, unb64, equal, canon } from "../lib/util.js";

const KIND = { t: "tip-vault-keylog-backup", ctx: "tip-vault-keylog-backup-v1", who: "the key log" };
const NAME_RE = /^keylog(add-\d{10})?-.*\.tvb$/;
const later = () => Object.assign(new Error("The key log cannot save its backup right now, so nothing was changed. Try again in a minute."), { status: 503 });

// state() gives { entries, checkpoints, log_keys, audit_keys } and root() the tree's root, both now.
export function createLogBackups({ state, root, outDir, keyFiles = {}, signer, backupPub, now = Date.now, log = () => {}, waitMs = 10e3, retryMs = 15e3, ...o }) {
  let last = 0, refuseUntil = 0;
  const seal = (prefix, value, extra) => {
    // Two files for the same place in the log are told apart by this time, so it only goes up.
    const bytes = te.encode(JSON.stringify(value)); last = Math.max(last + 1, now());
    return sealFile({ outDir, prefix, body: { t: KIND.t, v: 1, made_at: last, size: bytes.length, sha256: createHash("sha256").update(bytes).digest("hex"), ...extra }, read: async (a, z) => bytes.subarray(a, z), signer: signer(), kind: KIND, backupPub });
  };
  const s = schedule({ firstMs: 5000, ...o, outDir, now, log, make: async () => {
    const st = state(), snap = structuredClone({ ...st, checkpoints: st.checkpoints.slice(-20) }), secrets = {};
    for (const [name, path] of Object.entries(keyFiles)) if (path) secrets[name] = readFileSync(path, "utf8");
    const r = await seal("keylog", { ...snap, secrets }, { kind: "full", entries: snap.entries.length, root: b64(await root(snap.entries.length)) });
    trimUnsent(outDir, now()); return r;
  } });
  // True once the sender removed the file, which it does only when storage confirmed the same bytes.
  async function stored(name, ms) {
    const f = join(outDir, name);
    for (const end = performance.now() + ms; performance.now() < end; await new Promise((r) => setTimeout(r, 50))) if (!existsSync(f)) return true;
    return false;
  }
  return {
    ...s, status: () => (refuseUntil ? "late" : s.status()),
    // Saves entry number `index` outside this machine, or throws and nothing may be published. An
    // entry refused here may still arrive in storage. That is harmless: it was never published, and
    // the entry that takes its number later has a later time.
    async entry({ index, entry, root: r, log_keys, audit_keys }) {
      if (performance.now() < refuseUntil) throw later();
      let name = null;
      try {
        ({ name } = await seal("keylogadd-" + String(index).padStart(10, "0"), { entry, log_keys, audit_keys }, { kind: "entry", entries: index + 1, root: r }));
        if (await stored(name, waitMs)) { refuseUntil = 0; return; }
        try { unlinkSync(join(outDir, name)); } catch (e) { if (e.code === "ENOENT") { refuseUntil = 0; return; } throw e; }
      } catch (e) { log("key log entry not backed up", e?.message); }
      if (name) log("key log entry refused: storage did not confirm its backup");
      refuseUntil = performance.now() + retryMs; throw later();
    },
    // A full backup that storage has confirmed.
    async fullStored(ms = 120e3) { const r = await s.run(); if (!(await stored(r.name, ms))) throw later(); return r; },
  };
}

// Puts a log together from a folder of downloaded backups: the newest full one, then every entry
// after it. files: paths. Returns { log, secrets, info }, or throws when an entry is missing.
// Files that do not open are named in info.refused: whoever holds the storage pass can add some.
export async function rebuild({ files, key, logPubs }) {
  const fulls = [], adds = new Map(), pubs = [...logPubs]; let left = files.filter((f) => NAME_RE.test(f.split("/").pop())), refused;
  // Backups made after a rotation are signed by the new key. It is learnt from a backup that a key
  // known here signed, so the rest are tried again whenever a key is added.
  for (let known = -1; known < pubs.length; ) {
    known = pubs.length; refused = []; const again = [];
    for (const f of left) {
      const parts = [];
      try {
        const body = await openSealed({ file: f, key, pubs, kind: KIND, write: async (d) => { parts.push(Buffer.from(d)); } }), value = JSON.parse(td.decode(Buffer.concat(parts)));
        if (body.kind === "full") fulls.push({ body, value }); else if (body.kind === "entry") { const i = body.entries - 1, x = adds.get(i); if (!x || body.made_at > x.body.made_at) adds.set(i, { body, value }); }
        for (const k of value.log_keys?.keys ?? []) { const p = unb64(k.pub); if (!pubs.some((q) => equal(p, q))) pubs.push(p); }
      } catch (e) { again.push(f); refused.push(`${f.split("/").pop()}: ${e.message}`); }
    }
    left = again;
  }
  // More entries first: a log only grows, whatever the clock said.
  const full = fulls.sort((a, b) => b.body.entries - a.body.entries || b.body.made_at - a.body.made_at)[0];
  if (!full) throw new Error("there is no full backup of the key log here that opens" + (refused.length ? ` (${refused[0]})` : ""));
  const v = full.value, entries = v.entries, leaves = await Promise.all(entries.map((e) => leafHash(canon(e))));
  const check = async (body) => { if (leaves.length !== body.entries || b64(await mth(leaves)) !== body.root) throw new Error(`the backup of entry ${body.entries} does not continue the log`); };
  if (!entries.length) throw new Error("the key log in this backup is empty, so there is nothing to restore");
  await check(full.body);
  let at = full.body.made_at;
  for (let x; (x = adds.get(entries.length)); ) {
    entries.push(x.value.entry); leaves.push(await leafHash(canon(x.value.entry))); await check(x.body);
    v.log_keys = x.value.log_keys ?? v.log_keys; v.audit_keys = x.value.audit_keys ?? v.audit_keys; at = x.body.made_at;
  }
  const beyond = [...adds.keys()].filter((i) => i > entries.length); if (beyond.length) throw new Error(`entry ${entries.length + 1} is missing, but entry ${Math.min(...beyond) + 1} is here. Download every file from the storage and try again`);
  const { secrets = {}, ...log } = v;
  return { log, secrets, info: { full_at: full.body.made_at, last_at: at, entries: entries.length, after_full: entries.length - full.body.entries, root: b64(await mth(leaves)), refused } };
}
