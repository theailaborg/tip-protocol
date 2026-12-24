// Backups of the audit service's records (SPEC section 25): made while it works, readable only
// with the restore key, refused when altered, and enough to bring the service back.
import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { spawnSync } from "node:child_process";
import { mkdtemp, rm, readFile, writeFile, readdir, mkdir } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { identityBook, startPlaces, person } from "./helpers.js";
import { createCoordinator } from "../coordinator/coordinator.js";
import { openRepo } from "../coordinator/repo.js";
import { makeBackup, openBackup, mergeLedger, trimUnsent, waitingFiles, createBackups } from "../coordinator/backup.js";
import { sendWaiting, checkSendUrl } from "../coordinator/backup-send.js";
import { wrapSealKeysForAudit } from "../lib/client.js";
import { kem, sig } from "../lib/pq.js";
import { tombstone as TOMB } from "../lib/signed.js";
import { b64, equal, randomBytes } from "../lib/util.js";

const root = await mkdtemp(join(tmpdir(), "tip-vault-backup-")); test.after(() => rm(root, { recursive: true, force: true }));
let k = 0; const folder = async () => { const d = join(root, "d" + k++); await mkdir(d); return d; };
const S = sig.keygen(), R = kem.keygen(), key = { kem_sk: b64(R.secretKey), kem_pub: b64(R.publicKey) }, signer = { sk: S.secretKey, pub: S.publicKey };
const keyPath = join(root, "restore-key.json"); await writeFile(keyPath, JSON.stringify(key), { mode: 0o600 });
const tool = (...a) => spawnSync(process.execPath, ["scripts/audit-restore.js", "--key", keyPath, "--audit-pub", b64(S.publicKey), ...a], { cwd: new URL("..", import.meta.url).pathname, encoding: "utf8" });
const pad = "x".repeat(900);
function fill(repo, n, from = 0) { repo.tx(() => { for (let i = from; i < from + n; i++) repo.db.prepare("INSERT INTO kv (k, json) VALUES (?, ?)").run("row" + i, JSON.stringify("SECRET-MARK " + i + pad)); }); }

test("a backup taken while records change is whole, holds the write-ahead file, and leaves nothing readable behind", async () => {
  const dataDir = await folder(), outDir = await folder(), repo = openRepo(dataDir);
  fill(repo, 4000); await writeFile(join(dataDir, "usage.jsonl"), '{"seq":1}\n{"seq":2}\n{"seq'); await writeFile(join(dataDir, "vault-audit-key.json"), '{"sig_sk":"KEY-MARK"}');
  let writing = true; const writer = (async () => { for (let i = 4000; writing; i += 5) { fill(repo, 5, i); await new Promise((r) => setImmediate(r)); } })();
  let r; try { for (let i = 0; i < 25; i++) { for (const f of waitingFiles(outDir)) await rm(join(outDir, f)); r = await makeBackup({ db: repo.db, dataDir, outDir, keyFiles: { "vault-audit-key.json": join(dataDir, "vault-audit-key.json"), "none.json": undefined }, signer, backupPub: R.publicKey }); } } finally { writing = false; await writer; }
  assert.deepEqual((await readdir(dataDir)).filter((f) => f.startsWith("backup-work")), []); assert.deepEqual(await readdir(outDir), [r.name]);
  const raw = await readFile(join(outDir, r.name)); assert.ok(raw.length > 3e6); for (const m of ["SECRET-MARK", "KEY-MARK", "SQLite", "made_at"]) assert.ok(!raw.includes(m), m);
  const into = join(await folder(), "a.db"), b = await openBackup({ file: join(outDir, r.name), key, auditPubs: [S.publicKey], into });
  assert.ok(b.rows.kv >= 4001); assert.equal(b.usage_seq, 2, "a line still being written is left out");
  const db = new DatabaseSync(into); assert.equal(db.prepare("SELECT COUNT(*) n FROM kv").get().n, b.rows.kv); assert.equal(Buffer.from(db.prepare("SELECT bytes FROM backup_files WHERE name = 'data/usage.jsonl'").get().bytes).toString(), '{"seq":1}\n{"seq":2}\n'); db.close(); repo.close();
});

test("a wrong key, a wrong signer, a changed, cut or longer file: all refused, and nothing is left", async () => {
  const dataDir = await folder(), outDir = await folder(), repo = openRepo(dataDir); fill(repo, 2500);
  const r = await makeBackup({ db: repo.db, dataDir, outDir, signer, backupPub: R.publicKey }); repo.close();
  const good = await readFile(join(outDir, r.name)), dir = await folder(), into = join(dir, "x.db"), f = join(dir, "t.tvb");
  const no = async (bytes, re, o = {}) => { await writeFile(f, bytes); await assert.rejects(openBackup({ file: f, key, auditPubs: [S.publicKey], into, ...o }), re); assert.deepEqual(await readdir(dir), ["t.tvb"]); };
  const other = kem.keygen();
  await no(good, /another restore key/, { key: { kem_sk: b64(other.secretKey) } });
  await no(good, /not signed by the audit service/, { auditPubs: [sig.keygen().publicKey] });
  for (const at of [3, 9, 200, 5000, 1.5e6, good.length - 3].map(Math.trunc)) { const x = Buffer.from(good); x[at] ^= 1; await no(x, /./); }
  await no(good.subarray(0, good.length - 1), /./); await no(good.subarray(0, 1.2e6), /./); await no(good.subarray(0, 40), /cut short/); await no(Buffer.concat([good, Buffer.alloc(9)]), /./); await no(Buffer.alloc(0), /cut short/);
});

test("the tool checks without keeping anything, and never writes over a folder in use", async () => {
  const dataDir = await folder(), outDir = await folder(), repo = openRepo(dataDir); fill(repo, 10);
  const { name } = await makeBackup({ db: repo.db, dataDir, outDir, signer, backupPub: R.publicKey }); repo.close(); const file = join(outDir, name);
  const c = tool("--check", "--in", file); assert.equal(c.status, 0, c.stderr); assert.match(c.stdout, /Check passed/); assert.ok(!c.stdout.includes("SECRET"));
  assert.notEqual(tool("--out", dataDir, "--vp-ledger", "none", "--in", file).status, 0); assert.notEqual(tool("--out", join(root, "new1"), "--in", file).status, 0, "asks about VP's list");
  const g = join(root, "new2"), bad = tool("--out", g, "--vp-ledger", "/no/such/file", "--in", file); assert.equal(bad.status, 1); assert.deepEqual(await readdir(g), [], "a failed restore leaves nothing");
});

test("unsent backups never pile up: three at most, three days at most; health says when one is late", async () => {
  const d = await folder(), H = 3600e3, T = Date.UTC(2027, 0, 10), nm = (h) => `audit-${new Date(T - h * H).toISOString().replace(/[-:]|\.\d+/g, "")}-${"a".repeat(16)}.tvb`;
  for (const h of [100, 71, 48, 24, 0]) await writeFile(join(d, nm(h)), ""); trimUnsent(d, T); assert.deepEqual(waitingFiles(d), [nm(48), nm(24), nm(0)]);
  trimUnsent(d, T + 50 * H); assert.deepEqual(waitingFiles(d), [nm(0)]);
  const dataDir = await folder(), outDir = await folder(), repo = openRepo(dataDir); let t = T;
  const b = createBackups({ db: repo.db, dataDir, outDir, signer: () => signer, backupPub: R.publicKey, now: () => t, firstMs: 1e9, checkMs: 1e9 });
  assert.equal(b.status(), "ok"); const [x, y] = await Promise.all([b.run(), b.run()]); assert.equal(x.name, y.name, "one at a time");
  t += 39 * H; assert.equal(b.status(), "late", "made but never sent"); await writeFile(join(outDir, "sent.json"), JSON.stringify({ made_at: t - 30 * H })); assert.equal(b.status(), "ok"); await b.close(); repo.close();
});

test("the storage pass may only add files, over https, and a lost answer or a refusal loses no backup", async () => {
  const U = (q) => `https://acct.blob.core.windows.net/backups?sv=2024-11-04&sr=c&${q}&se=2027-12-01T00:00:00Z&sig=TOPSECRET`;
  assert.ok(checkSendUrl(U("sp=c")).expires); for (const q of ["sp=cr", "sp=racwdl", "sp=w", "x=1"]) assert.throws(() => checkSendUrl(U(q)), /nothing else/);
  assert.throws(() => checkSendUrl(U("sp=c").replace("https", "http")), /https/);
  const d = await folder(), n1 = `audit-20270101T000000Z-${"1".repeat(16)}.tvb`, n2 = `audit-20270102T000000Z-${"2".repeat(16)}.tvb`, logs = [], log = (...a) => logs.push(a.join(" "));
  await writeFile(join(d, n1), "one"); await writeFile(join(d, n2), "two"); await writeFile(join(d, "made.json"), "{}");
  const { createHash } = await import("node:crypto"); let mode = "down"; const got = [];
  const client = { getBlockBlobClient: (name) => ({ async upload(body, size, o) { assert.equal(o.conditions.ifNoneMatch, "*"); if (mode === "down") throw Object.assign(new Error(U("sp=c")), { statusCode: 503 }); if (mode === "taken") throw Object.assign(new Error("x"), { code: "BlobAlreadyExists" }); let s = ""; for await (const c of body()) s += c; assert.equal(s.length, size); got.push(name); return { contentMD5: createHash("md5").update(mode === "bad" ? "other" : s).digest() }; } }) };
  const go = () => sendWaiting({ url: U("sp=c"), outDir: d, client, log });
  assert.equal((await go()).failed, n1); mode = "bad"; assert.equal((await go()).failed, n1); assert.equal(waitingFiles(d).length, 2, "kept until storage has it");
  mode = "taken"; assert.equal((await go()).sent, 2); assert.deepEqual(waitingFiles(d), []); assert.equal(JSON.parse(await readFile(join(d, "sent.json"), "utf8")).name, n2);
  await writeFile(join(d, n1), "one"); mode = "ok"; assert.equal((await go()).sent, 1); assert.ok(!logs.join().includes("TOPSECRET"), "the pass is never logged");
});

test("VP's billing list fills the gap, and a list that disagrees is refused", () => {
  const e = (seq, bytes = 5) => ({ seq, at_ms: seq, tip_id: "t", object_id: "o" + seq, kind: "add", bytes, source: "register", plain_len_declared: false });
  assert.deepEqual(mergeLedger([e(1), e(2)], [e(4), e(2), e(3)]).map((x) => x.seq), [1, 2, 3, 4]); assert.equal(mergeLedger([e(1)], []).length, 1);
  assert.throws(() => mergeLedger([e(1)], [e(1, 6)]), /differs/); assert.throws(() => mergeLedger([e(1)], [e(3)]), /no billing entry 2/);
});

// The whole disaster: people work, a backup is made, they go on working, the machine is lost.
test("the service comes back from a backup: files stay safe, deletions stay deleted, billing goes on", async (t) => {
  const book = identityBook(), K = kem.keygen(), net = await startPlaces(2, book, { cfg: () => ({ auditPub: S.publicKey }) });
  // A stand-in for VP's billing intake with the same rules (server/vault_billing.py ingest).
  const held = new Map(); const vp = http.createServer((q, r) => { let s = ""; q.on("data", (c) => (s += c)); q.on("end", () => { const { statement: { body: b }, entries } = JSON.parse(s), cur = Math.max(0, ...held.keys()); const no = (o) => { r.writeHead(409); r.end(JSON.stringify(o)); };
    if (b.from_seq > cur + 1) return no({ cursor: cur }); for (const e of entries) if (held.has(e.seq) && held.get(e.seq).object_id + held.get(e.seq).kind !== e.object_id + e.kind) return no({ error: "differs", cursor: cur });
    for (const e of entries) if (!held.has(e.seq)) held.set(e.seq, e); r.end(JSON.stringify({ cursor: Math.max(0, ...held.keys()) })); }); }); await new Promise((r) => vp.listen(0, "127.0.0.1", r));
  const keyFile = join(root, "audit-key.json"); await writeFile(keyFile, JSON.stringify({ sig_sk: b64(S.secretKey), sig_pub: b64(S.publicKey), kem_sk: b64(K.secretKey), kem_pub: b64(K.publicKey) }));
  const outDir = await folder(), logs = [], reg = ["us-e", "us-w"];
  let away = null; const real = globalThis.fetch;
  globalThis.fetch = (u, o) => (away && String(u).startsWith(away) ? Promise.reject(new Error("away")) : real(u, o)); t.after(() => { globalThis.fetch = real; });
  const start = async (dataDir) => { const c = await createCoordinator({ dataDir, copies: 2, places: net.places.map((p, i) => ({ id: p.id, url: p.url, region: reg[i], domain: "ab"[i], org: "ab"[i] })), sigSk: S.secretKey, sigPub: S.publicKey, kemSk: K.secretKey, kemPub: K.publicKey, identity: book.resolver, eraseFrom: null, quiet: true, log: (...a) => logs.push(a.join(" ")), allowShare: true, allowOwners: true,
    usage: { url: `http://127.0.0.1:${vp.address().port}/`, token: "t", everyMs: 0 }, backup: { pub: R.publicKey, dir: outDir, keyFiles: { "vault-audit-key.json": keyFile }, timers: { firstMs: 1e9, checkMs: 1e9 } } }); c.C = { url: `http://127.0.0.1:${c.port}`, aud: "audit" }; return c; };
  let A = await start(await folder()); const ana = await person(book, "tip://id/US-aa00000000000001"), ben = await person(book, "tip://id/US-bb00000000000002");
  for (const p of [ana, ben]) for (const pl of net.places) await p.client.call(pl, "PUT", "/v1/vault/account", { record: p.record });
  const add = async (p) => { const data = randomBytes(3000), pl = net.places[0], up = await p.client.upload({ place: pl, slot: 0, length: data.length, readData: (a, z) => data.subarray(a, z), recipients: [p.session.owner] });
    await p.client.call(A.C, "POST", "/v1/coord/objects", { object_id: up.object_id, primary: { place_id: pl.id, slot: 0 }, want: 2, seal_keys: await wrapSealKeysForAudit(up.sealKeys, K.publicKey, up.object_id, p.tipId) }); return { id: up.object_id, data }; };
  const reads = async (p, f, pl) => equal((await p.client.download({ place: pl, id: f.id, identity: p.session.owner })).data, f.data);
  try {
    assert.equal((await (await fetch(A.C.url + "/v1/coord/health")).json()).backup, "ok");
    const kept = await add(ana), doomed = await add(ana), trashed = await add(ben), gone = await add(ben); await A.billing.pushUsage();
    const { name } = await A.backups.run();
    // After the backup: a new file, a deletion for good, a file moved to Trash.
    const late = await add(ben); const tb = TOMB.sign({ t: "tip-vault-tombstone", v: 1, object_id: doomed.id, owner: ana.tipId, at: Date.now() }, ana.dev.secretKey);
    await ana.client.call(A.C, "POST", `/v1/coord/objects/${doomed.id}/delete`, { tombstone: tb }); assert.ok((await A.load(doomed.id)).tombstoned);
    await ben.client.trash({ coord: A.C, id: trashed.id }); await ben.client.requestDelete({ coord: A.C, id: gone.id }); assert.ok((await A.load(gone.id)).tombstoned); await A.billing.pushUsage(); const before = held.size; assert.ok(before >= 5);
    await A.close();

    // Without VP's list the service must stop and say so, never skip entries.
    const g0 = join(root, "blind"); assert.equal(tool("--out", g0, "--vp-ledger", "none", "--in", join(outDir, name)).status, 0);
    A = await start(join(g0, "data")); await add(ana); const p0 = await A.billing.pushUsage(); assert.equal(p0.error, "ledger behind VP"); assert.equal(held.size, before); assert.ok(logs.some((l) => /usage push stopped/.test(l))); await A.close();

    const vf = join(root, "vp.jsonl"); await writeFile(vf, [...held.values()].map((e) => JSON.stringify(e)).join("\n"));
    const g = join(root, "restored"), rt = tool("--out", g, "--vp-ledger", vf, "--in", join(outDir, name)); assert.equal(rt.status, 0, rt.stderr);
    assert.equal(JSON.parse(await readFile(join(g, "secrets", "vault-audit-key.json"), "utf8")).sig_pub, b64(S.publicKey), "the signing key comes back too");
    // One place is away when the service comes back: what the other knows counts, and it asks again.
    away = net.places[1].url; A = await start(join(g, "data")); assert.ok(A.repo.kv.get("restored", null), "not finished while a place is away"); assert.ok((await A.load(trashed.id)).state.trash); away = null;
    await A.catchUpAll(); await A.auditAll(); await A.auditAll();
    assert.ok((await A.load(kept.id)).copies.filter((c) => c.state === "healthy").length === 2); for (const pl of net.places) assert.ok(await reads(ana, kept, pl));
    const d = await A.load(doomed.id); assert.ok(d.tombstoned, "a deletion made after the backup is learnt from the places"); for (const pl of net.places) assert.ok(!(await reads(ana, doomed, pl).catch(() => false)));
    // The two known limits of any backup: what came after it. The files themselves are unharmed.
    assert.equal(await A.load(late.id), null); assert.ok(await reads(ben, late, net.places[0]));
    const tr = await A.load(trashed.id); assert.ok(tr.state.trash, "moved to Trash after the backup: known again from the places"); assert.ok(!tr.copies.some((c) => c.lagging)); assert.equal(A.repo.kv.get("restored", null), null);
    await ben.client.restore({ coord: A.C, id: trashed.id }); assert.ok(!(await A.load(trashed.id)).state.trash, "and it can be changed as before");
    assert.ok((await A.load(gone.id)).tombstoned, "deleted by its owners after the backup");
    const n = held.size; const fresh = await add(ana); const p1 = await A.billing.pushUsage(); assert.ok(p1.ok, JSON.stringify(p1)); assert.ok([...held.values()].some((e) => e.object_id === fresh.id), "new entries reach VP"); assert.ok(held.size > n);
  } finally { await A.close().catch(() => {}); await net.stop(); vp.close(); }
});

// Runs with `npm run test:azure`, against Azurite: a pass that may only create.
test("a create-only storage pass: a backup arrives, and the pass cannot read, list, replace or delete it", { skip: !process.env.VAULT_AZURE_CONNECTION_STRING }, async () => {
  const { BlobServiceClient, ContainerClient, ContainerSASPermissions } = await import("@azure/storage-blob");
  const own = BlobServiceClient.fromConnectionString(process.env.VAULT_AZURE_CONNECTION_STRING).getContainerClient("audit-backups-" + Date.now()); await own.create();
  const url = await own.generateSasUrl({ permissions: ContainerSASPermissions.parse("c"), expiresOn: new Date(Date.now() + 864e5) });
  const dataDir = await folder(), outDir = await folder(), repo = openRepo(dataDir); fill(repo, 3000);
  const r = await makeBackup({ db: repo.db, dataDir, outDir, signer, backupPub: R.publicKey }); repo.close(); const bytes = await readFile(join(outDir, r.name)), logs = [], log = (...a) => logs.push(a.join(" "));
  assert.deepEqual(await sendWaiting({ url, outDir, log }), { sent: 1, failed: null }, logs.join()); assert.deepEqual(waitingFiles(outDir), []);
  assert.ok(equal(new Uint8Array(await own.getBlockBlobClient(r.name).downloadToBuffer()), new Uint8Array(bytes)));
  await writeFile(join(outDir, r.name), "other bytes"); await sendWaiting({ url, outDir, log }); assert.equal((await own.getBlockBlobClient(r.name).getProperties()).contentLength, bytes.length, "never replaced");
  const pass = new ContainerClient(url), b = pass.getBlockBlobClient(r.name);
  await assert.rejects(b.downloadToBuffer()); await assert.rejects(b.delete()); await assert.rejects(b.upload("x", 1)); await assert.rejects((async () => { for await (const _ of pass.listBlobsFlat()) break; })());
  await own.delete();
});
