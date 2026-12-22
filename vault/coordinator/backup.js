// Backups of the audit service's records (SPEC section 25). This service makes a clean copy of its
// database, signs it, and encrypts it to a restore key whose private half is kept on no server.
// A separate process (backup-send.js) sends the encrypted file to storage: the process that can
// read the records holds no storage credential, and the one with the credential sees no records.
//
// File: "TIPVAB1\n" | u32 header length | tipv1 header (lib/format.js) | encrypted segments.
// Inside: u32 statement length | the signed statement | the SQLite database.
// The key log uses the same file with its own statement (directory/backup.js).
import { DatabaseSync, backup as sqliteBackup } from "node:sqlite";
import { createHash } from "node:crypto";
import { mkdirSync, existsSync, readFileSync, writeFileSync, renameSync, rmSync, readdirSync, statSync, statfsSync } from "node:fs";
import { open, mkdtemp } from "node:fs/promises";
import { join } from "node:path";
import { createFile, kemRecipient, bodySegment, sealSegment, openHeader, openSegment, checkPadding, wipeContext, plan, checkHeaderShape, TAG } from "../lib/format.js";
import { sig, kem } from "../lib/pq.js";
import { te, td, canon, b64, unb64, concat, equal, hex, randomBytes, readU64be, parseStrict } from "../lib/util.js";

const MAGIC = te.encode("TIPVAB1\n"), AUDIT = { t: "tip-vault-audit-backup", ctx: "tip-vault-audit-backup-v1", who: "the audit service" };
const HOUR = 3600e3, MiB = 1048576, STATEMENT_MAX = 65536, HEADER_MAX = 65536;
export const FILE_RE = /^(audit|keylog|keylogadd-\d{10})-\d{8}T\d{6}Z-[0-9a-f]{16}\.tvb$/;
const ENTRY_RE = /^keylogadd-/; // one key log entry, kept or removed by the key log itself
// Unsent backups kept on this machine: the newest three, for three days at most. With the
// storage's own expiry this stays inside the five weeks a deletion certificate names.
const KEEP_UNSENT = 3, UNSENT_MAX_MS = 72 * HOUR;
// The records this service keeps outside its database (billing.js, coordinator.js).
const SIDE_FILES = ["standing.json", "usage.jsonl", "usage-push.json", "keys.json"];

const u32 = (n) => { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, n); return b; };
const readU32 = (b) => new DataView(b.buffer, b.byteOffset, 4).getUint32(0);
export const readJson = (f, dflt = null) => { try { return JSON.parse(readFileSync(f, "utf8")); } catch { return dflt; } };
export const writeJson = (f, v) => { writeFileSync(f + ".tmp", JSON.stringify(v), { mode: 0o600 }); renameSync(f + ".tmp", f); };
async function sha256File(f) { const fh = await open(f); try { const h = createHash("sha256"); for await (const c of fh.createReadStream({ autoClose: false })) h.update(c); return h.digest("hex"); } finally { await fh.close(); } }
async function readExactly(fh, start, len) {
  const b = new Uint8Array(len); let n = 0;
  while (n < len) { const r = await fh.read(b, n, len - n, start + n); if (!r.bytesRead) throw new Error("the backup file is cut short"); n += r.bytesRead; }
  return b;
}
const tableNames = (db) => db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite%' ORDER BY name").all().map((r) => r.name);
const rowCounts = (db) => Object.fromEntries(tableNames(db).filter((t) => t !== "backup_files").map((t) => [t, db.prepare(`SELECT COUNT(*) AS n FROM "${t}"`).get().n]));
const sound = (db) => db.prepare("PRAGMA quick_check").get().quick_check === "ok";

// Signs body ({ t, v, made_at, size, sha256, ... }), encrypts it with the `size` bytes that read(from, to)
// gives, and puts the file in outDir under its final name only when it is whole.
export async function sealFile({ outDir, prefix, body, read, signer, kind, backupPub }) {
  const st = te.encode(JSON.stringify({ body, sig: b64(sig.sign(te.encode(canon(body)), signer.sk, kind.ctx)) }));
  const lead = concat(u32(st.length), st), total = lead.length + body.size;
  const name = `${prefix}-${new Date(body.made_at).toISOString().replace(/[-:]|\.\d+/g, "")}-${hex(randomBytes(8))}.tvb`, part = join(outDir, name + ".part");
  const f = await createFile(total, [await kemRecipient(backupPub)]), header = te.encode(JSON.stringify(f.header));
  try {
    const dst = await open(part, "w", 0o600);
    try {
      const at = async (a, z) => { const x = a < lead.length ? lead.subarray(a, Math.min(z, lead.length)) : new Uint8Array(0); return z > lead.length ? concat(x, await read(Math.max(a, lead.length) - lead.length, z - lead.length)) : x; };
      await dst.writeFile(concat(MAGIC, u32(header.length), header));
      for (let i = 0; i < f.plan.n; i++) await dst.writeFile(await sealSegment(f.ctx, i, f.plan.n, await bodySegment(f.plan, i, total, at)));
      await dst.sync();
    } finally { await dst.close(); }
    renameSync(part, join(outDir, name));
    return { name, bytes: statSync(join(outDir, name)).size, made_at: body.made_at };
  } finally { wipeContext(f.ctx); rmSync(part, { force: true }); }
}

// Makes one encrypted backup in outDir and returns { name, bytes, made_at }. The readable copy
// lives in dataDir (as private as the database beside it) and is always removed.
// keyFiles: { name: path } of the service's own key files, without which its records are no use.
export async function makeBackup({ db, dataDir, outDir, keyFiles = {}, signer, backupPub, now = Date.now }) {
  mkdirSync(outDir, { recursive: true, mode: 0o700 });
  for (const f of readdirSync(dataDir)) if (f.startsWith("backup-work-")) rmSync(join(dataDir, f), { recursive: true, force: true });
  for (const f of readdirSync(outDir)) if (f.endsWith(".part")) rmSync(join(outDir, f), { force: true });
  const { page_count } = db.prepare("PRAGMA page_count").get(), { page_size } = db.prepare("PRAGMA page_size").get();
  const fs = statfsSync(outDir); if (fs.bavail * fs.bsize < 3 * page_count * page_size + 1024 * MiB) throw new Error("not enough free disk for a backup");
  const work = await mkdtemp(join(dataDir, "backup-work-")), copy = join(work, "audit.db"), made_at = now();
  try {
    // SQLite's own online copy, which includes the write-ahead file, where recent records live. It
    // reads through its own connection, in one step: sharing the connection the service writes
    // through makes some copies fail, and copying in many steps starts again at every write.
    const own = new DatabaseSync(join(dataDir, "audit.db"), { readOnly: true });
    try { await sqliteBackup(own, copy, { rate: 0x7fffffff }); } finally { own.close(); }
    const c = new DatabaseSync(copy); let rows, usage_seq = 0;
    try {
      c.exec("PRAGMA journal_mode = DELETE; CREATE TABLE backup_files (name TEXT PRIMARY KEY, bytes BLOB NOT NULL)");
      const put = c.prepare("INSERT INTO backup_files (name, bytes) VALUES (?, ?)");
      for (const f of SIDE_FILES) if (existsSync(join(dataDir, f))) {
        let bytes = readFileSync(join(dataDir, f));
        // The ledger may be read while its last line is being written.
        if (f === "usage.jsonl") { bytes = bytes.subarray(0, bytes.lastIndexOf(10) + 1); usage_seq = bytes.reduce((n, x) => n + (x === 10), 0); }
        put.run("data/" + f, bytes);
      }
      for (const [name, path] of Object.entries(keyFiles)) if (path) put.run("secrets/" + name, readFileSync(path));
      if (!sound(c)) throw new Error("the copy of the database is damaged");
      rows = rowCounts(c);
    } finally { c.close(); }
    const size = statSync(copy).size, body = { t: AUDIT.t, v: 1, made_at, size, sha256: await sha256File(copy), rows, usage_seq };
    const src = await open(copy);
    try { return await sealFile({ outDir, prefix: "audit", body, read: (a, z) => readExactly(src, a, z - a), signer, kind: AUDIT, backupPub }); } finally { await src.close(); trimUnsent(outDir, now()); }
  } finally { rmSync(work, { recursive: true, force: true }); }
}
export const waitingFiles = (outDir) => { try { return readdirSync(outDir).filter((f) => FILE_RE.test(f)).sort(); } catch { return []; } };
const madeAt = (name) => { const m = /-(\d{4})(\d\d)(\d\d)T(\d\d)(\d\d)(\d\d)Z/.exec(name); return Date.UTC(m[1], m[2] - 1, m[3], m[4], m[5], m[6]); };
export function trimUnsent(outDir, t) { const all = waitingFiles(outDir).filter((f) => !ENTRY_RE.test(f)); all.forEach((f, i) => { if (i < all.length - KEEP_UNSENT || t - madeAt(f) > UNSENT_MAX_MS) rmSync(join(outDir, f), { force: true }); }); }

// Decrypts a file sealFile made, hands its bytes to write(bytes) in order, and returns the signed
// body. It checks the encryption, the signature, the size and the digest, so nothing written may be
// used before it returns.
export async function openSealed({ file, key, pubs, kind, write }) {
  const sk = unb64(key.kem_sk), me = { ...(await kemRecipient(kem.publicOf(sk))), sk };
  const src = await open(file); let ctx = null;
  try {
    const lead = await readExactly(src, 0, MAGIC.length + 4);
    if (!equal(lead.subarray(0, MAGIC.length), MAGIC)) throw new Error("this is not a TIP Vault backup");
    const hl = readU32(lead.subarray(MAGIC.length)); if (hl < 2 || hl > HEADER_MAX) throw new Error("bad backup header");
    const h = parseStrict(td.decode(await readExactly(src, lead.length, hl))); checkHeaderShape(h);
    ctx = await openHeader(h, me).catch((e) => { throw new Error(e.message === "not a recipient" ? "this backup was made for another restore key" : e.message); });
    const start = lead.length + hl, stored = (await src.stat()).size - start, seg = h.seg + TAG, n = Math.ceil(stored / seg);
    if (n < 1) throw new Error("the backup file is cut short");
    let L = 0, b = null, skip = 0; const hash = createHash("sha256");
    for (let i = 0; i < n; i++) {
      const pt = await openSegment(ctx, i, n, await readExactly(src, start + i * seg, Math.min(seg, stored - i * seg)));
      if (i === 0) {
        L = readU64be(pt, 0); if (plan(L).storedLen !== stored) throw new Error("the backup file has the wrong length");
        const sl = readU32(pt.subarray(8)); if (sl > STATEMENT_MAX || 12 + sl > pt.length) throw new Error("bad backup statement");
        const statement = parseStrict(td.decode(pt.subarray(12, 12 + sl))); skip = 12 + sl; b = statement?.body;
        if (b?.t !== kind.t || b.v !== 1 || !pubs.some((p) => sig.verify(unb64(statement.sig), te.encode(canon(b)), p, kind.ctx))) throw new Error("this backup is not signed by " + kind.who);
        if (4 + sl + b.size !== L) throw new Error("the backup does not match its statement");
      }
      checkPadding(i, pt, L, h.seg);
      const data = pt.subarray(i === 0 ? skip : 0, Math.max(0, Math.min(pt.length, L + 8 - i * h.seg)));
      hash.update(data); await write(data);
    }
    if (hash.digest("hex") !== b.sha256) throw new Error("the backup does not match its statement");
    return b;
  } finally { if (ctx) wipeContext(ctx); await src.close(); }
}
// Decrypts a backup of the audit service into `into` (the database) and checks the database too.
export async function openBackup({ file, key, auditPubs, into }) {
  let dst = await open(into, "wx", 0o600), ok = false;
  try {
    const b = await openSealed({ file, key, pubs: auditPubs, kind: AUDIT, write: (d) => dst.writeFile(d) });
    await dst.sync(); await dst.close(); dst = null;
    const db = new DatabaseSync(into, { readOnly: true });
    try { if (!sound(db)) throw new Error("the database in this backup is damaged"); if (canon(rowCounts(db)) !== canon(b.rows)) throw new Error("the row counts do not match the statement"); } finally { db.close(); }
    ok = true; return b;
  } finally { if (dst) await dst.close(); if (!ok) rmSync(into, { force: true }); }
}

// VP holds every billing entry it was sent, by number. Entries made after the backup are added
// from VP's list, or the restored service would give their numbers to new entries, which VP
// refuses. Returns the whole ledger; throws when the two lists disagree.
export function mergeLedger(ours, vps) {
  const same = (a, b) => ["tip_id", "object_id", "kind", "bytes", "at_ms"].every((k) => a[k] === b[k]);
  const out = [...ours];
  for (const e of [...vps].sort((a, b) => a.seq - b.seq)) {
    if (e.seq <= ours.length) { if (!same(ours[e.seq - 1], e)) throw new Error(`billing entry ${e.seq} differs from VP's`); continue; }
    if (e.seq !== out.length + 1) throw new Error(`VP's list has no billing entry ${out.length + 1}`);
    out.push({ seq: e.seq, at_ms: e.at_ms, tip_id: e.tip_id, object_id: e.object_id, kind: e.kind, bytes: e.bytes, source: e.source ?? "restore", plain_len_declared: !!e.plain_len_declared });
  }
  return out;
}

// The schedule of a service's backups. status() is what its health page shows: "ok", or "late" when
// no backup reached storage for one and a half periods plus two hours ("off" where there is none).
export function schedule({ outDir, make, everyMs = 24 * HOUR, now = Date.now, log = () => {}, checkMs = 10 * 60e3, firstMs = 60e3 }) {
  const stateFile = join(outDir, "made.json"), started = now(); let running = null;
  mkdirSync(outDir, { recursive: true, mode: 0o700 });
  const run = () => (running ??= make().then((r) => { writeJson(stateFile, r); log("backup made", r.name, r.bytes); return r; }).finally(() => { running = null; }));
  const tick = () => { if (now() - (readJson(stateFile)?.made_at ?? 0) >= everyMs) return run().catch((e) => log("backup failed", e?.message)); trimUnsent(outDir, now()); };
  const first = setTimeout(tick, firstMs), timer = setInterval(tick, checkMs); first.unref?.(); timer.unref?.();
  const status = () => (now() - (readJson(join(outDir, "sent.json"))?.made_at ?? started) <= 1.5 * everyMs + 2 * HOUR ? "ok" : "late");
  return { run, status, async close() { clearTimeout(first); clearInterval(timer); await running?.catch(() => {}); } };
}
export const createBackups = ({ db, dataDir, keyFiles, signer, backupPub, ...o }) =>
  schedule({ ...o, make: () => makeBackup({ db, dataDir, outDir: o.outDir, keyFiles, signer: signer(), backupPub, now: o.now }) });
export const backupMadeAt = madeAt;
