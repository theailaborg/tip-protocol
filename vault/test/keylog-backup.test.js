// Backups of the key log (SPEC section 25a): every entry is in storage before a witness sees it, a
// restored log continues the published one, and one that lacks an entry stays closed.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtemp, rm, readFile, writeFile, readdir, mkdir, copyFile, rename } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { identityBook, person } from "./helpers.js";
import { createDirectory, createWitness } from "../directory/directory.js";
import { createDirectoryClient, publishVaultKey } from "../lib/directory-client.js";
import { waitingFiles } from "../coordinator/backup.js";
import { sendWaiting } from "../coordinator/backup-send.js";
import * as K from "../lib/keys.js";
import { sig, kem } from "../lib/pq.js";
import { makeRotation } from "../lib/rotation.js";
import { b64 } from "../lib/util.js";

const root = await mkdtemp(join(tmpdir(), "tip-vault-keylog-backup-")); test.after(() => rm(root, { recursive: true, force: true }));
let k = 0; const folder = async () => { const d = join(root, "d" + k++); await mkdir(d); return d; };
const R = kem.keygen(), keyPath = join(root, "restore-key.json"); await writeFile(keyPath, JSON.stringify({ kem_sk: b64(R.secretKey), kem_pub: b64(R.publicKey) }));
const tool = (pub, ...a) => spawnSync(process.execPath, ["scripts/keylog-restore.js", "--key", keyPath, "--log-pub", b64(pub), ...a], { cwd: new URL("..", import.meta.url).pathname, encoding: "utf8" });

// One key log with its witness, its outbox and a stand-in for the sender that moves files to `store`.
async function world({ waitMs = 1500, witnesses = 1 } = {}) {
  const S = sig.keygen(), W = Array.from({ length: witnesses }, () => sig.keygen()), wit = W.map((w) => createWitness({ sk: w.secretKey, logPub: S.publicKey }));
  const book = identityBook(), outDir = await folder(), store = await folder(), logs = [], keyFile = join(root, `log-key-${k}.json`); await writeFile(keyFile, JSON.stringify({ sig_sk: b64(S.secretKey), sig_pub: b64(S.publicKey) }));
  const w = { S, wit, book, outDir, store, logs, up: true, seen: null };
  const pump = setInterval(async () => { if (w.up && !w.busy) { w.busy = true; for (const f of waitingFiles(outDir)) { await copyFile(join(outDir, f), join(store, f)).catch(() => {}); await rm(join(outDir, f), { force: true }); if (!f.startsWith("keylogadd")) await writeFile(join(outDir, "sent.json"), JSON.stringify({ made_at: Date.now() })); } w.busy = false; } }, 20);
  w.start = async (dataDir, o = {}) => { const d = await createDirectory({ dataDir, logSk: S.secretKey, logPub: S.publicKey, identity: book.resolver, quiet: true, rejoinMs: 100, log: (...a) => logs.push(a.join(" ")), witnesses: wit.map((x) => ({ cosign: async (a) => { w.seen?.(a.checkpoint.body.size); return x.cosign(a); } })), backup: { pub: R.publicKey, dir: outDir, keyFiles: { "vault-log-key.json": keyFile, "vault-log-next-key.json": o.nextFile }, timers: { waitMs, retryMs: 1000, firstMs: 1e9, checkMs: 1e9 } }, ...o }); d.url = `http://127.0.0.1:${d.port}`; return d; };
  w.client = (d, pinned) => createDirectoryClient({ url: d.url, logPub: S.publicKey, witnessPubs: W.map((x) => x.publicKey), pinned });
  w.publish = async (d, p, version = 1) => { const entry = await K.vaultKeyEntry({ tipId: p.tipId, identityPub: p.id.publicKey, identitySk: p.id.secretKey, kemPub: p.session.shareIdentity.pub, version, now: Date.now() }); const r = await fetch(d.url + "/v1/dir/keys", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ entry }) }); return { status: r.status, body: await r.json() }; };
  w.person = (n) => person(book, `tip://id/US-${String(n).padStart(16, "0")}`); w.stop = () => clearInterval(pump); return w;
}

test("the log is lost right after new entries: it comes back whole, and people and witnesses go on", async () => {
  const w = await world({ witnesses: 2 }); let D = await w.start(await folder());
  try {
    const p = []; for (let i = 1; i <= 6; i++) p.push(await w.person(i));
    assert.equal((await (await fetch(D.url + "/v1/dir/health")).json()).backup, "ok");
    for (const x of p.slice(0, 2)) assert.equal((await w.publish(D, x)).status, 200);
    await D.backups.fullStored();
    // Entries after the full backup, and a person who saw the newest checkpoint.
    w.seen = async (n) => { if (n > 2) assert.ok((await readdir(w.store)).some((f) => f.startsWith("keylogadd-" + String(n - 1).padStart(10, "0"))), "in storage before a witness sees it"); };
    for (const x of p.slice(2, 5)) assert.equal((await w.publish(D, x)).status, 200);
    const c = w.client(D); await c.vaultKeyOf(p[4].tipId, p[4].id.publicKey); const pinned = c.pin; assert.equal(pinned.size, 5);
    await D.close();                                                          // the machine is gone

    for (const f of await readdir(w.store)) { const raw = await readFile(join(w.store, f)); for (const m of ["tip://id", "sig_sk", "vault-key", "made_at"]) assert.ok(!raw.includes(m)); }
    const chk = tool(w.S.publicKey, "--check", "--in", w.store); assert.equal(chk.status, 0, chk.stderr); assert.match(chk.stdout, /then 3 later entries/); assert.ok(!chk.stdout.includes("tip://"));
    const g = join(root, "back"), t = tool(w.S.publicKey, "--out", g, "--in", w.store); assert.equal(t.status, 0, t.stderr);
    assert.equal(JSON.parse(await readFile(join(g, "secrets", "vault-log-key.json"), "utf8")).sig_pub, b64(w.S.publicKey), "the signing key comes back too");
    D = await w.start(join(g, "data")); assert.equal(D.restoring, false); assert.equal(D.size, 5);
    const c2 = w.client(D, pinned); for (const x of p.slice(0, 5)) await c2.vaultKeyOf(x.tipId, x.id.publicKey);
    assert.equal((await w.publish(D, p[5])).status, 200); await c2.vaultKeyOf(p[5].tipId, p[5].id.publicKey); assert.equal(c2.pin.size, 6, "the same history goes on");
  } finally { await D.close().catch(() => {}); w.stop(); }
});

test("a restored log that lacks a published entry stays closed and signs nothing new, until the entry is found", async () => {
  const w = await world(); let D = await w.start(await folder());
  try {
    const p = [await w.person(11), await w.person(12), await w.person(13)];
    await w.publish(D, p[0]); await D.backups.fullStored(); await w.publish(D, p[1]); await w.publish(D, p[2]); await D.close();
    const adds = (await readdir(w.store)).filter((f) => f.startsWith("keylogadd-")).sort(), aside = await folder(), last = adds.at(-1), mid = adds.at(-2);
    // A gap in the middle is seen by the tool.
    await rename(join(w.store, mid), join(aside, mid)); const gap = tool(w.S.publicKey, "--out", join(root, "gap"), "--in", w.store); assert.equal(gap.status, 1); assert.match(gap.stderr, /entry 2 is missing, but entry 3 is here/); await rename(join(aside, mid), join(w.store, mid));
    // A missing last entry only the witness can see.
    await rename(join(w.store, last), join(aside, last)); const g = join(root, "short"); assert.equal(tool(w.S.publicKey, "--out", g, "--in", w.store).status, 0);
    D = await w.start(join(g, "data")); assert.equal(D.restoring, true); assert.ok(w.logs.some((l) => /stays closed: log went backwards/.test(l)));
    for (const path of ["/v1/dir/checkpoint", "/v1/dir/keys/" + encodeURIComponent(p[0].tipId)]) assert.equal((await fetch(D.url + path)).status, 503);
    assert.equal((await w.publish(D, await w.person(14))).status, 503); assert.equal((await (await fetch(D.url + "/v1/dir/health")).json()).ok, false);
    await new Promise((r) => setTimeout(r, 350)); assert.equal(D.restoring, true); assert.equal(D.size, 2); await D.close();
    D = await w.start(join(g, "data")); assert.equal(D.restoring, true, "a restart does not open it"); await D.close();
    await rename(join(aside, last), join(w.store, last)); const g2 = join(root, "whole"); assert.equal(tool(w.S.publicKey, "--out", g2, "--in", w.store).status, 0);
    D = await w.start(join(g2, "data")); assert.equal(D.restoring, false); assert.equal(D.size, 3);
  } finally { await D.close().catch(() => {}); w.stop(); }
});

test("a restored log waits for a witness that is away, then opens on its own", async () => {
  const w = await world({ witnesses: 2 }); let D = await w.start(await folder());
  try {
    const a = await w.person(21); await w.publish(D, a); await D.backups.fullStored(); await D.close(); const g = join(root, "wait"); assert.equal(tool(w.S.publicKey, "--out", g, "--in", w.store).status, 0);
    const real = w.wit[1].cosign; w.wit[1].cosign = async () => { throw new Error("away"); }; D = await w.start(join(g, "data")); assert.equal(D.restoring, true); w.wit[1].cosign = real;
    for (let i = 0; i < 40 && D.restoring; i++) await new Promise((r) => setTimeout(r, 50)); assert.equal(D.restoring, false); await w.client(D).vaultKeyOf(a.tipId, a.id.publicKey);
  } finally { await D.close().catch(() => {}); w.stop(); }
});

test("storage is away: a new key is refused, nothing is published, and the page's own retry finishes it", async () => {
  const w = await world({ waitMs: 200 }), D = await w.start(await folder());
  try {
    const a = await w.person(31), b = await w.person(32); await w.publish(D, a); await D.backups.fullStored();
    w.up = false; let asked = 0; w.seen = () => { asked++; }; const r = await w.publish(D, b); assert.equal(r.status, 503); assert.match(r.body.error, /nothing was changed/); assert.equal(asked, 0); assert.equal(D.size, 1); assert.deepEqual(waitingFiles(w.outDir), []);
    const t0 = performance.now(); assert.equal((await w.publish(D, b)).status, 503); assert.ok(performance.now() - t0 < 150, "refused at once, so nobody waits in line"); assert.equal(D.backups.status(), "late");
    await w.client(D).vaultKeyOf(a.tipId, a.id.publicKey);                   // reading goes on
    w.up = true; const c = w.client(D); const done = await publishVaultKey({ url: D.url, dir: c, tipId: b.tipId, identityPub: b.id.publicKey, identitySk: b.id.secretKey, kemPub: b.session.shareIdentity.pub, vaultKeyEntry: K.vaultKeyEntry, retries: 9, retryMs: 500 });
    assert.equal(done.published, true); assert.equal(D.size, 2); assert.equal(D.backups.status(), "ok");
  } finally { await D.close(); w.stop(); }
});

test("an entry that was refused but still reached storage never replaces the one that was published", async () => {
  const w = await world({ waitMs: 200 }); let D = await w.start(await folder());
  try {
    const [a, b, c, d] = [await w.person(41), await w.person(42), await w.person(43), await w.person(44)]; await w.publish(D, a); await D.backups.fullStored();
    // The sender copies b's entry but its answer comes too late.
    w.up = false; const late = setInterval(async () => { for (const f of waitingFiles(w.outDir)) await copyFile(join(w.outDir, f), join(w.store, f)).catch(() => {}); }, 20); assert.equal((await w.publish(D, b)).status, 503); clearInterval(late); w.up = true; await D.close();
    const src = join(root, "live2"); assert.equal(tool(w.S.publicKey, "--out", src, "--in", w.store).status, 0);
    // The log itself never kept b's entry: c takes its number, then d follows.
    const st = JSON.parse(await readFile(join(src, "data", "log.json"), "utf8")); assert.equal(st.entries.length, 2); st.entries.pop(); await writeFile(join(src, "data", "log.json"), JSON.stringify(st));
    D = await w.start(join(src, "data")); assert.equal(D.restoring, false); assert.equal((await w.publish(D, c)).status, 200);
    await D.close(); const two = (await readdir(w.store)).filter((f) => f.startsWith("keylogadd-0000000001")); assert.equal(two.length, 2);
    const g = join(root, "back5"); const t = tool(w.S.publicKey, "--out", g, "--in", w.store); assert.equal(t.status, 0, t.stderr);
    D = await w.start(join(g, "data")); assert.equal(D.restoring, false, "the witness agrees"); await w.client(D).vaultKeyOf(c.tipId, c.id.publicKey); await assert.rejects(w.client(D).vaultKeyOf(b.tipId, b.id.publicKey)); assert.equal((await w.publish(D, d)).status, 200);
  } finally { await D.close().catch(() => {}); w.stop(); }
});

test("files someone else puts in the storage are skipped; a wrong key or a damaged full backup is refused", async () => {
  const w = await world(), D = await w.start(await folder()), other = await world(), E = await other.start(await folder());
  try {
    await w.publish(D, await w.person(51)); await D.backups.fullStored(); await other.publish(E, await other.person(52)); await E.backups.fullStored();
    const theirs = (await readdir(other.store)).find((f) => f.startsWith("keylog-")); await copyFile(join(other.store, theirs), join(w.store, theirs)); await writeFile(join(w.store, `keylog-29990101T000000Z-${"f".repeat(16)}.tvb`), "junk");
    const ok = tool(w.S.publicKey, "--check", "--in", w.store); assert.equal(ok.status, 0, ok.stderr); assert.equal(ok.stdout.match(/^Skipped /gm).length, 2); assert.match(ok.stdout, /not signed by the key log/);
    assert.match(tool(sig.keygen().publicKey, "--check", "--in", w.store).stderr, /no full backup/);
    const bad = await folder(), full = (await readdir(w.store)).find((f) => f.startsWith("keylog-2026") || (f.startsWith("keylog-2") && !f.includes("2999") && f !== theirs)), x = await readFile(join(w.store, full)); x[x.length - 9] ^= 1; await writeFile(join(bad, full), x);
    const g = join(root, "never"), r = tool(w.S.publicKey, "--out", g, "--in", bad); assert.equal(r.status, 1); assert.deepEqual(await readdir(g).catch(() => []), []);
    const used = await folder(); await writeFile(join(used, "log.json"), "{}"); assert.match(tool(w.S.publicKey, "--out", used, "--in", w.store).stderr, /not empty/);
  } finally { await D.close(); await E.close(); w.stop(); other.stop(); }
});

test("rotations survive: the new log key is in storage before it signs, and the audit key's rotation is not entered twice", async () => {
  const w = await world(), N = sig.keygen(), A1 = sig.keygen(), A2 = sig.keygen(), nextFile = join(root, "next.json"), dataDir = await folder(); await writeFile(nextFile, JSON.stringify({ sig_sk: b64(N.secretKey), sig_pub: b64(N.publicKey) }));
  const o = { auditPub: A1.publicKey, nextFile, nextLog: { sk: N.secretKey, pub: N.publicKey } }; let D = await w.start(dataDir, { ...o, nextLog: undefined });
  try {
    const a = await w.person(61); await w.publish(D, a); const c = w.client(D); await c.vaultKeyOf(a.tipId, a.id.publicKey); await D.close();
    w.up = false; D = await w.start(dataDir, { ...o, backup: undefined, nextLog: undefined }); await D.close(); w.up = true;
    D = await w.start(dataDir, o); assert.equal(D.logRing.keys.length, 2); assert.equal(D.size, 2);
    const rotation = await makeRotation({ service: "audit", oldSk: A1.secretKey, oldPub: A1.publicKey, newSk: A2.secretKey, newPub: A2.publicKey }), send = async () => (await fetch(D.url + "/v1/dir/rotation", { method: "POST", body: JSON.stringify({ rotation }) }));
    w.up = false; D.backups && assert.equal((await send()).status, 503); assert.equal(D.auditRing.keys.length, 1, "a refused rotation is not half taken"); w.up = true; await new Promise((r) => setTimeout(r, 1100));
    assert.equal((await send()).status, 200); await D.close();
    const g = join(root, "rot"), t = tool(w.S.publicKey, "--out", g, "--in", w.store); assert.equal(t.status, 0, t.stderr); assert.equal(JSON.parse(await readFile(join(g, "secrets", "vault-log-next-key.json"), "utf8")).sig_pub, b64(N.publicKey));
    D = await w.start(join(g, "data"), { ...o, auditPub: A1.publicKey }); assert.equal(D.restoring, false); assert.equal(D.size, 3); assert.equal(D.auditRing.keys.length, 2); assert.equal((await (await send()).json()).duplicate, true); assert.equal(D.size, 3);
    const c2 = w.client(D, c.pin); await c2.vaultKeyOf(a.tipId, a.id.publicKey);
  } finally { await D.close().catch(() => {}); w.stop(); }
});

test("stopped between saving an entry and its checkpoint: the next start publishes it", async () => {
  const w = await world(), dataDir = await folder(); let D = await w.start(dataDir);
  try {
    const a = await w.person(71), b = await w.person(72); await w.publish(D, a); await w.publish(D, b); await D.close();
    const f = join(dataDir, "log.json"), st = JSON.parse(await readFile(f, "utf8")); st.checkpoints.pop(); await writeFile(f, JSON.stringify(st));
    D = await w.start(dataDir); await w.client(D).vaultKeyOf(b.tipId, b.id.publicKey); assert.equal((await D.latest()).checkpoint.body.size, 2);
  } finally { await D.close().catch(() => {}); w.stop(); }
});

test("the sender puts a waiting entry first, and does not mind one that was taken back", async () => {
  const d = await folder(), full = `keylog-20270101T000000Z-${"1".repeat(16)}.tvb`, one = `keylogadd-0000000007-20270102T000000Z-${"2".repeat(16)}.tvb`, two = one.replace("07-", "08-"), got = []; for (const f of [full, one, two]) await writeFile(join(d, f), f);
  const { createHash } = await import("node:crypto"), url = "https://a.blob.core.windows.net/b?sr=c&sp=c&sig=x";
  const client = { getBlockBlobClient: (name) => ({ async upload(body) { if (name === two) { await rm(join(d, two)); throw Object.assign(new Error("gone"), { code: "ENOENT" }); } let s = ""; for await (const c of body()) s += c; got.push(name); return { contentMD5: createHash("md5").update(s).digest() }; } }) };
  assert.deepEqual(await sendWaiting({ url, outDir: d, client }), { sent: 2, failed: null }); assert.deepEqual(got, [one, full]); assert.equal(JSON.parse(await readFile(join(d, "sent.json"), "utf8")).name, full);
});

test("a damaged or missing log file stops the key log; only a new one starts empty", async () => {
  const w = await world(), dataDir = await folder(), D = await w.start(dataDir);
  try {
    await w.publish(D, await w.person(81)); await D.backups.fullStored(); await D.close(); const f = join(dataDir, "log.json"), good = await readFile(f, "utf8");
    await writeFile(f, good.slice(0, 500)); await assert.rejects(w.start(dataDir), /cannot be read/); await rm(f); await assert.rejects(w.start(dataDir), /is missing/);
    await writeFile(f, good); const again = await w.start(dataDir); assert.equal(again.size, 1); await again.close();
  } finally { w.stop(); }
});
